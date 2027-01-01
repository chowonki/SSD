using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace SecureErase.Core;

/// <summary>Opens query and exclusive sessions on <c>\\.\PhysicalDriveN</c>.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsDiskSessionFactory : IDiskSessionFactory
{
    private readonly WindowsDiskEnumerator _enumerator = new();

    public WindowsDiskSessionFactory() { }

    public IDiskSession OpenForQuery(DiskInfo disk)
    {
        ArgumentNullException.ThrowIfNull(disk);

        // Pass-through IOCTLs need read/write access; nothing is locked and nothing is written. NO_BUFFERING keeps
        // ReadAt on the same sector-aligned contract as the exclusive session.
        SafeFileHandle handle = NativeMethods.Open(disk.DevicePath, NativeMethods.GENERIC_READ | NativeMethods.GENERIC_WRITE,
            NativeMethods.FILE_FLAG_NO_BUFFERING, out int error);
        if (error != 0)
        {
            handle.Dispose();
            throw new Win32IoException("CreateFile", error, Strings.WinDiskOpenFailed(disk.DevicePath, error));
        }

        try
        {
            long length = QueryLength(handle, out _);
            if (length <= 0) length = disk.SizeBytes;
            return new WindowsDiskSession(disk, handle, [], exclusive: false, length);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    public IDiskSession OpenExclusive(DiskInfo disk, DiskSessionOptions options, IEraseLog log)
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(log);

        // ---- defense in depth: re-validate the target right before touching any volume ------------------------------
        DiskInfo? fresh = _enumerator.GetDisk(disk.Index);
        if (fresh is null)
        {
            log.Error("disk.open", Strings.WinDiskOpenFailed(disk.DevicePath, Win32IoException.ErrorFileNotFound),
                status: DeviceStatus.FromWin32(Win32IoException.ErrorFileNotFound));
            throw new Win32IoException("CreateFile", Win32IoException.ErrorFileNotFound,
                Strings.WinDiskOpenFailed(disk.DevicePath, Win32IoException.ErrorFileNotFound));
        }
        if (!fresh.Identity.Matches(disk.Identity))
        {
            log.Error("disk.open", Strings.WinDiskChangedBeforeOpen(disk.DevicePath));
            throw new SafetyViolationException(SafetyCheckResult.Refuse(SafetyViolation.IdentityMismatch, Strings.IdentityMismatch));
        }
        if (fresh.IsProtected || disk.IsProtected)
        {
            string reason = fresh.IsProtected ? fresh.ProtectedReason : disk.ProtectedReason;
            log.Error("disk.open", reason);
            throw new SafetyViolationException(SafetyCheckResult.Refuse(SafetyViolation.ProtectedDisk, reason));
        }

        // Every volume known from the caller's snapshot plus every volume found now.
        var volumes = new List<VolumeInfo>(fresh.Volumes);
        foreach (VolumeInfo v in disk.Volumes)
        {
            if (!volumes.Any(x => VolumeMapper.SamePath(x.VolumeGuidPath, v.VolumeGuidPath)))
                volumes.Add(v);
        }

        // Volumes whose disk could not be determined cannot be locked; record them so a later write refusal is explicable.
        try
        {
            foreach (VolumeProbe probe in VolumeMapper.EnumerateVolumes())
            {
                if (probe.State == VolumeMapState.Failed)
                    log.Warn("volume.enumerate", Strings.WinUnmappedVolumeWarning(probe.GuidPath, probe.MapError), status: DeviceStatus.FromWin32(probe.MapError));
            }
        }
        catch (Win32IoException ex)
        {
            // The fresh snapshot above would have been fully protected in this case; treat a late failure the same way.
            log.Error("volume.enumerate", ex.Message, status: DeviceStatus.FromWin32(ex.Win32ErrorCode));
            throw;
        }

        var lockedVolumes = new List<SafeFileHandle>();
        SafeFileHandle? diskHandle = null;
        try
        {
            foreach (VolumeInfo volume in volumes)
                lockedVolumes.Add(LockAndDismount(volume, options, log));

            diskHandle = NativeMethods.Open(disk.DevicePath, NativeMethods.GENERIC_READ | NativeMethods.GENERIC_WRITE,
                NativeMethods.FILE_FLAG_NO_BUFFERING | NativeMethods.FILE_FLAG_WRITE_THROUGH, out int openError);
            if (openError != 0)
            {
                log.Error("disk.open", Strings.WinDiskOpenFailed(disk.DevicePath, openError), status: DeviceStatus.FromWin32(openError));
                throw new Win32IoException("CreateFile", openError, Strings.WinDiskOpenFailed(disk.DevicePath, openError));
            }

            // The device behind the number may have changed since enumeration (hot-plug): compare the identity of the
            // handle that will actually be written to.
            DiskIdentity opened = WindowsDiskEnumerator.QueryIdentity(diskHandle);
            if (!opened.Matches(disk.Identity))
            {
                log.Error("disk.open", Strings.WinDiskChangedBeforeOpen(disk.DevicePath));
                throw new SafetyViolationException(SafetyCheckResult.Refuse(SafetyViolation.IdentityMismatch, Strings.IdentityMismatch));
            }

            long length = QueryLength(diskHandle, out int lengthError);
            if (length <= 0)
            {
                log.Error("disk.open", Strings.WinDiskLengthUnavailable(disk.DevicePath, lengthError), status: DeviceStatus.FromWin32(lengthError));
                throw new Win32IoException("IOCTL_DISK_GET_LENGTH_INFO", lengthError, Strings.WinDiskLengthUnavailable(disk.DevicePath, lengthError));
            }
            if (length != disk.SizeBytes)
            {
                log.Error("disk.open", Strings.WinDiskChangedBeforeOpen(disk.DevicePath));
                throw new SafetyViolationException(SafetyCheckResult.Refuse(SafetyViolation.IdentityMismatch, Strings.IdentityMismatch));
            }

            log.Info("disk.open", Strings.WinDiskOpened(disk.DevicePath), status: DeviceStatus.FromWin32(0));
            return new WindowsDiskSession(disk, diskHandle, lockedVolumes, exclusive: true, length);
        }
        catch
        {
            // Nothing has been written: release everything (disk first, then the volume locks).
            diskHandle?.Dispose();
            foreach (SafeFileHandle h in lockedVolumes) h.Dispose();
            throw;
        }
    }

    private static SafeFileHandle LockAndDismount(VolumeInfo volume, DiskSessionOptions options, IEraseLog log)
    {
        string name = volume.DisplayName == volume.VolumeGuidPath ? volume.VolumeGuidPath : $"{volume.DisplayName} [{volume.VolumeGuidPath}]";
        string devicePath = volume.VolumeGuidPath.TrimEnd('\\'); // with the backslash the root directory would be opened

        SafeFileHandle handle = NativeMethods.Open(devicePath, NativeMethods.GENERIC_READ | NativeMethods.GENERIC_WRITE, 0, out int openError);
        if (openError != 0)
        {
            handle.Dispose();
            log.Error("volume.lock", Strings.WinVolumeOpenFailed(name, openError), status: DeviceStatus.FromWin32(openError));
            throw new VolumeLockException(volume.VolumeGuidPath, "CreateFile", openError);
        }

        try
        {
            int attempts = Math.Max(1, options.LockRetryCount);
            int lockError = 0;
            int attempt = 0;
            while (attempt < attempts)
            {
                attempt++;
                lockError = NativeMethods.Ioctl(handle, NativeMethods.FSCTL_LOCK_VOLUME);
                if (lockError == 0) break;
                if (attempt < attempts && options.LockRetryDelay > TimeSpan.Zero)
                    Thread.Sleep(options.LockRetryDelay);
            }

            if (lockError == 0)
            {
                log.Info("volume.lock", Strings.WinVolumeLocked(name, attempt), status: DeviceStatus.FromWin32(0));
            }
            else if (options.ForceDismount)
            {
                log.Warn("volume.lock", Strings.WinVolumeLockSkippedForced(name, lockError), status: DeviceStatus.FromWin32(lockError));
            }
            else
            {
                log.Error("volume.lock", Strings.WinVolumeLockFailed(name, attempt, lockError), status: DeviceStatus.FromWin32(lockError));
                throw new VolumeLockException(volume.VolumeGuidPath, "FSCTL_LOCK_VOLUME", lockError);
            }

            int dismountError = NativeMethods.Ioctl(handle, NativeMethods.FSCTL_DISMOUNT_VOLUME);
            if (dismountError != 0)
            {
                log.Error("volume.dismount", Strings.WinVolumeDismountFailed(name, dismountError), status: DeviceStatus.FromWin32(dismountError));
                throw new VolumeLockException(volume.VolumeGuidPath, "FSCTL_DISMOUNT_VOLUME", dismountError);
            }
            log.Info("volume.dismount", Strings.WinVolumeDismounted(name), status: DeviceStatus.FromWin32(0));
            return handle;
        }
        catch
        {
            handle.Dispose(); // releases the lock if it was taken
            throw;
        }
    }

    /// <summary>IOCTL_DISK_GET_LENGTH_INFO on a handle opened with read access; 0 when the query failed.</summary>
    private static unsafe long QueryLength(SafeFileHandle disk, out int win32Error)
    {
        NativeMethods.GET_LENGTH_INFORMATION info = default;
        win32Error = NativeMethods.Ioctl(disk, NativeMethods.IOCTL_DISK_GET_LENGTH_INFO, null, 0, &info,
            NativeMethods.SizeOfGetLengthInformation, out uint returned);
        if (win32Error == 0 && returned < NativeMethods.SizeOfGetLengthInformation)
            win32Error = Win32IoException.ErrorInvalidData;
        return win32Error == 0 ? info.Length : 0;
    }
}
