using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace SecureErase.Core;

/// <summary>How reliably a volume could be mapped to physical disks.</summary>
internal enum VolumeMapState
{
    /// <summary>The disk numbers are known.</summary>
    Mapped,
    /// <summary>The volume device is not backed by a physical disk (CD-ROM, RAM disk, ...).</summary>
    NoDiskBacking,
    /// <summary>The mapping query failed: the volume may be on ANY disk (callers must fail closed).</summary>
    Failed,
}

/// <summary>One volume found by FindFirstVolume/FindNextVolume.</summary>
internal sealed record VolumeProbe
{
    /// <summary><c>\\?\Volume{GUID}\</c> (with trailing backslash).</summary>
    public required string GuidPath { get; init; }
    public string[] MountPoints { get; init; } = [];
    public string Label { get; init; } = "";
    public string FileSystem { get; init; } = "";
    public long SizeBytes { get; init; }
    public int[] Disks { get; init; } = [];
    public VolumeMapState State { get; init; }
    /// <summary>NT device name such as <c>\Device\HarddiskVolume3</c>; empty when unknown.</summary>
    public string NtDeviceName { get; init; } = "";
    /// <summary>Win32 error of the failed mapping query (0 when mapped).</summary>
    public int MapError { get; init; }
}

/// <summary>Volume enumeration and volume-to-disk mapping (read-only; volumes are opened with access 0).</summary>
[SupportedOSPlatform("windows")]
internal static unsafe class VolumeMapper
{
    private const int PathBufferChars = 1024;

    /// <summary>Enumerates every volume by volume GUID.</summary>
    /// <exception cref="Win32IoException">The enumeration itself failed.</exception>
    internal static List<VolumeProbe> EnumerateVolumes()
    {
        var result = new List<VolumeProbe>();
        NativeMethods.SetThreadErrorMode(NativeMethods.SEM_FAILCRITICALERRORS, out uint oldMode);
        try
        {
            char* name = stackalloc char[PathBufferChars];
            IntPtr find = NativeMethods.FindFirstVolumeW(name, PathBufferChars);
            if (find == new IntPtr(-1))
                throw new Win32IoException("FindFirstVolumeW", LastError());
            try
            {
                while (true)
                {
                    string guidPath = new(name);
                    if (guidPath.Length > 0)
                        result.Add(Probe(guidPath));

                    if (!NativeMethods.FindNextVolumeW(find, name, PathBufferChars))
                    {
                        int error = Marshal.GetLastPInvokeError();
                        if (error == 18) break; // ERROR_NO_MORE_FILES
                        throw new Win32IoException("FindNextVolumeW", error != 0 ? error : Win32IoException.ErrorGenFailure);
                    }
                }
            }
            finally
            {
                NativeMethods.FindVolumeClose(find);
            }
        }
        finally
        {
            NativeMethods.SetThreadErrorMode(oldMode, out _);
        }
        return result;
    }

    private static VolumeProbe Probe(string guidPath)
    {
        string[] mountPoints = GetMountPoints(guidPath);
        (string label, string fileSystem) = GetVolumeInformation(guidPath);
        string ntName = GetNtDeviceName(guidPath);

        VolumeMapState state;
        int[] disks = [];
        long size = 0;
        int mapError;

        using SafeFileHandle handle = NativeMethods.Open(guidPath.TrimEnd('\\'), 0, 0, out int openError);
        if (openError != 0)
        {
            state = VolumeMapState.Failed;
            mapError = openError;
        }
        else
        {
            state = MapToDisks(handle, out disks, out size, out mapError);
        }

        return new VolumeProbe
        {
            GuidPath = guidPath,
            MountPoints = mountPoints,
            Label = label,
            FileSystem = fileSystem,
            SizeBytes = size,
            Disks = disks,
            State = state,
            NtDeviceName = ntName,
            MapError = mapError,
        };
    }

    /// <summary>IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, falling back to IOCTL_STORAGE_GET_DEVICE_NUMBER.</summary>
    private static VolumeMapState MapToDisks(SafeFileHandle volume, out int[] disks, out long size, out int error)
    {
        disks = [];
        size = 0;

        int capacity = 8;
        int extentsError;
        while (true)
        {
            int bytes = NativeMethods.SizeOfVolumeDiskExtentsHeader + NativeMethods.SizeOfDiskExtent * capacity;
            byte* buffer = (byte*)NativeMemory.AllocZeroed((nuint)bytes);
            try
            {
                extentsError = NativeMethods.Ioctl(volume, NativeMethods.IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, null, 0, buffer, bytes, out uint returned);
                if (extentsError == 0)
                {
                    uint count = *(uint*)buffer;
                    long available = ((long)returned - NativeMethods.SizeOfVolumeDiskExtentsHeader) / NativeMethods.SizeOfDiskExtent;
                    if (count == 0 || count > available)
                    {
                        // Inconsistent answer: never trust a partial extent list.
                        error = Win32IoException.ErrorInvalidData;
                        return VolumeMapState.Failed;
                    }
                    var set = new SortedSet<int>();
                    var extents = (NativeMethods.DISK_EXTENT*)(buffer + NativeMethods.SizeOfVolumeDiskExtentsHeader);
                    for (uint i = 0; i < count; i++)
                    {
                        set.Add(checked((int)extents[i].DiskNumber));
                        size += extents[i].ExtentLength;
                    }
                    disks = [.. set];
                    error = 0;
                    return VolumeMapState.Mapped;
                }
            }
            finally
            {
                NativeMemory.Free(buffer);
            }

            if ((extentsError is Win32IoException.ErrorMoreData or Win32IoException.ErrorInsufficientBuffer) && capacity < 4096)
            {
                capacity *= 4;
                continue;
            }
            break;
        }

        // Fallback for simple volumes / drivers without the extents IOCTL.
        NativeMethods.STORAGE_DEVICE_NUMBER number = default;
        int numberError = NativeMethods.Ioctl(volume, NativeMethods.IOCTL_STORAGE_GET_DEVICE_NUMBER, null, 0, &number,
            NativeMethods.SizeOfStorageDeviceNumber, out uint numberReturned);
        if (numberError == 0 && numberReturned >= NativeMethods.SizeOfStorageDeviceNumber)
        {
            if (number.DeviceType == NativeMethods.FILE_DEVICE_DISK && number.DeviceNumber != uint.MaxValue)
            {
                disks = [checked((int)number.DeviceNumber)];
                error = 0;
                return VolumeMapState.Mapped;
            }
            // CD-ROM, DVD and other non-disk device types.
            error = 0;
            return VolumeMapState.NoDiskBacking;
        }

        error = extentsError;
        bool extentsUnsupported = IsNotSupported(extentsError);
        bool numberUnsupported = numberError == 0 || IsNotSupported(numberError);
        return extentsUnsupported && numberUnsupported ? VolumeMapState.NoDiskBacking : VolumeMapState.Failed;
    }

    private static bool IsNotSupported(int error) =>
        error is Win32IoException.ErrorInvalidFunction or Win32IoException.ErrorNotSupported or Win32IoException.ErrorInvalidParameter;

    private static string[] GetMountPoints(string guidPath)
    {
        uint capacity = PathBufferChars;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            char[] buffer = new char[capacity];
            fixed (char* p = buffer)
            {
                if (NativeMethods.GetVolumePathNamesForVolumeNameW(guidPath, p, capacity, out uint needed))
                {
                    var list = new List<string>();
                    int start = 0;
                    for (int i = 0; i < buffer.Length; i++)
                    {
                        if (buffer[i] != '\0') continue;
                        if (i == start) break; // double NUL
                        list.Add(new string(buffer, start, i - start));
                        start = i + 1;
                    }
                    return [.. list];
                }
                if (Marshal.GetLastPInvokeError() != Win32IoException.ErrorMoreData || needed <= capacity)
                    return [];
                capacity = needed + 1;
            }
        }
        return [];
    }

    private static (string Label, string FileSystem) GetVolumeInformation(string guidPath)
    {
        const int chars = 261;
        char* label = stackalloc char[chars];
        char* fileSystem = stackalloc char[chars];
        label[0] = '\0';
        fileSystem[0] = '\0';
        if (!NativeMethods.GetVolumeInformationW(guidPath, label, chars, out _, out _, out _, fileSystem, chars))
            return ("", ""); // RAW, locked BitLocker, no media: unknown
        return (new string(label).Trim(), new string(fileSystem).Trim());
    }

    /// <summary><c>\\?\Volume{GUID}\</c> → <c>\Device\HarddiskVolumeN</c> via QueryDosDevice("Volume{GUID}").</summary>
    private static string GetNtDeviceName(string guidPath)
    {
        const string prefix = @"\\?\";
        if (!guidPath.StartsWith(prefix, StringComparison.Ordinal)) return "";
        string dosName = guidPath[prefix.Length..].TrimEnd('\\');
        char* target = stackalloc char[PathBufferChars];
        uint length = NativeMethods.QueryDosDeviceW(dosName, target, PathBufferChars);
        return length == 0 ? "" : new string(target);
    }

    /// <summary>Result of resolving a file-system path to its volume.</summary>
    /// <param name="OnOpticalOrImage">The location is on a DRIVE_CDROM volume: a real optical drive or a mounted ISO
    /// image, whose backing file may be on any disk.</param>
    internal readonly record struct PathVolume(string? GuidPath, bool NotOnLocalDisk, bool OnOpticalOrImage = false);

    /// <summary>
    /// Resolves the volume GUID path that contains <paramref name="path"/>. <c>NotOnLocalDisk</c> is true for network,
    /// CD-ROM and RAM-disk locations (which cannot be on an erasable physical disk); <c>GuidPath</c> is null when the
    /// volume could not be determined.
    /// </summary>
    internal static PathVolume ResolvePathVolume(string path)
    {
        if (path.StartsWith(@"\\", StringComparison.Ordinal) && !path.StartsWith(@"\\?\", StringComparison.Ordinal)
            && !path.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return new PathVolume(null, NotOnLocalDisk: true); // UNC share
        }

        char* buffer = stackalloc char[PathBufferChars];
        if (!NativeMethods.GetVolumePathNameW(path, buffer, PathBufferChars))
            return new PathVolume(null, false);
        string mountPoint = new(buffer);

        uint driveType = NativeMethods.GetDriveTypeW(mountPoint);
        if (driveType is NativeMethods.DRIVE_REMOTE or NativeMethods.DRIVE_CDROM or NativeMethods.DRIVE_RAMDISK)
            return new PathVolume(null, NotOnLocalDisk: true, OnOpticalOrImage: driveType == NativeMethods.DRIVE_CDROM);

        if (!NativeMethods.GetVolumeNameForVolumeMountPointW(mountPoint, buffer, PathBufferChars))
            return new PathVolume(null, false);
        return new PathVolume(new string(buffer), false);
    }

    internal static bool SamePath(string a, string b) =>
        string.Equals(a.TrimEnd('\\'), b.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);

    private static int LastError()
    {
        int error = Marshal.GetLastPInvokeError();
        return error != 0 ? error : Win32IoException.ErrorGenFailure;
    }
}
