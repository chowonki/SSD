using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace SecureErase.Core;

/// <summary>
/// An open physical disk plus the volume handles that keep its volumes locked. Disposal closes the disk handle first
/// and the volume handles afterwards (closing a volume handle releases its lock).
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class WindowsDiskSession : IDiskSession
{
    private readonly SafeFileHandle _disk;
    private readonly List<SafeFileHandle> _volumes;
    private readonly WindowsRawDisk _rawDisk;
    private bool _disposed;

    internal WindowsDiskSession(DiskInfo disk, SafeFileHandle diskHandle, IReadOnlyList<SafeFileHandle> lockedVolumes,
        bool exclusive, long length)
    {
        Disk = disk;
        IsExclusive = exclusive;
        _disk = diskHandle;
        _volumes = [.. lockedVolumes];
        _rawDisk = new WindowsRawDisk(diskHandle, length, disk.LogicalSectorSize, disk.PhysicalSectorSize, writable: exclusive);
        Ata = new WindowsAtaPassThrough(diskHandle);
        Scsi = new WindowsScsiPassThrough(diskHandle);
        Nvme = disk.BusType == BusType.Nvme ? new WindowsNvmeDevice(diskHandle) : null;
    }

    public DiskInfo Disk { get; }
    public bool IsExclusive { get; }
    public IRawDisk RawDisk => _rawDisk;
    public INvmeDevice? Nvme { get; }
    public IAtaPassThrough Ata { get; }
    public IScsiPassThrough Scsi { get; }

    public Win32Result ReinitializeMedia(ReinitializeMediaOptions? options)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureExclusive();

        if (options is null)
            return new Win32Result(NativeMethods.Ioctl(_disk, NativeMethods.IOCTL_STORAGE_REINITIALIZE_MEDIA));

        NativeMethods.STORAGE_REINITIALIZE_MEDIA input = default;
        input.Version = NativeMethods.SizeOfStorageReinitializeMedia;
        input.Size = NativeMethods.SizeOfStorageReinitializeMedia;
        input.TimeoutInSeconds = options.TimeoutSeconds;
        input.SanitizeOption = ((uint)options.Method & 0xF) | (options.DisallowUnrestrictedSanitizeExit ? 0x10u : 0u);
        return new Win32Result(NativeMethods.Ioctl(_disk, NativeMethods.IOCTL_STORAGE_REINITIALIZE_MEDIA, &input,
            NativeMethods.SizeOfStorageReinitializeMedia, null, 0, out _));
    }

    public Win32Result DeleteDriveLayout()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureExclusive();
        return new Win32Result(NativeMethods.Ioctl(_disk, NativeMethods.IOCTL_DISK_DELETE_DRIVE_LAYOUT));
    }

    public Win32Result UpdateProperties()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return new Win32Result(NativeMethods.Ioctl(_disk, NativeMethods.IOCTL_DISK_UPDATE_PROPERTIES));
    }

    private void EnsureExclusive()
    {
        if (!IsExclusive)
            throw new InvalidOperationException("The disk session is not exclusive; destructive operations are not allowed.");
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _rawDisk.Dispose();
        _disk.Dispose();
        // Closing a volume handle releases its FSCTL_LOCK_VOLUME lock.
        foreach (SafeFileHandle volume in _volumes) volume.Dispose();
        _volumes.Clear();
    }
}
