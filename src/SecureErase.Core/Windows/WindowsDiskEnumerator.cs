using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace SecureErase.Core;

/// <summary>
/// Enumerates <c>\\.\PhysicalDriveN</c> devices. Read-only: every device is opened with access 0 and only query IOCTLs
/// are issued. Safety flags fail closed: whenever the information needed to clear a flag is missing, the flag is set.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsDiskEnumerator : IDiskEnumerator
{
    /// <summary>Physical drive numbers 0..MaxProbedDiskNumber-1 are probed (numbers may be sparse); any higher number
    /// referenced by a volume extent is probed as well.</summary>
    internal const int MaxProbedDiskNumber = 128;

    private const int ErrorPathNotFound = 3;

    public WindowsDiskEnumerator() { }

    public IReadOnlyList<DiskInfo> GetDisks() => Snapshot(null);

    public DiskInfo? GetDisk(int index)
    {
        if (index < 0) return null;
        // The volume mapping of the whole machine is needed to compute the safety flags of a single disk.
        return Snapshot(index).FirstOrDefault(d => d.Index == index);
    }

    // =================================================================================================================

    private sealed class DiskFacts
    {
        public int Index;
        public long SizeBytes;
        public string Vendor = "", Model = "", Serial = "", Revision = "";
        public BusType BusType = BusType.Unknown;
        public int LogicalSectorSize = 512, PhysicalSectorSize = 512;
        public bool? SeekPenalty, TrimEnabled;
        public bool RemovableMedia, Hotplug, ReadOnly, Offline, Clustered;
        public PartitionStyle PartitionStyle = PartitionStyle.Unknown;
        public List<PartitionInfo> Partitions = [];
        /// <summary>True only after a complete, successful answer of the respective query.</summary>
        public bool DescriptorKnown, LayoutKnown;
        /// <summary>IOCTL_DISK_IS_CLUSTERED failed for a reason other than "not implemented by this stack".</summary>
        public bool ClusterStateUnknown;
        public string LayoutId = "";
    }

    /// <summary>Which disks carry one kind of protected content.</summary>
    private sealed class FlagSet
    {
        public bool All;
        public readonly HashSet<int> Disks = [];
        public bool Contains(int index) => All || Disks.Contains(index);

        public void Add(VolumeProbe volume)
        {
            switch (volume.State)
            {
                case VolumeMapState.Mapped:
                    Disks.UnionWith(volume.Disks);
                    break;
                case VolumeMapState.Failed:
                    All = true; // fail closed: the volume may be on any disk
                    break;
                case VolumeMapState.NoDiskBacking:
                    break;
            }
        }
    }

    private static List<DiskInfo> Snapshot(int? onlyIndex)
    {
        bool winPe = WindowsPlatformEnvironment.DetectWindowsPE();

        // ---- volumes ------------------------------------------------------------------------------------------------
        List<VolumeProbe> volumes;
        bool volumesFailed = false;
        try
        {
            volumes = VolumeMapper.EnumerateVolumes();
        }
        catch (Win32IoException)
        {
            volumes = [];
            volumesFailed = true; // every safety flag fails closed below
        }

        var boot = new FlagSet { All = volumesFailed };
        var exe = new FlagSet { All = volumesFailed };
        var page = new FlagSet { All = volumesFailed };

        // Boot volume (%SystemRoot%).
        string? bootGuid = null;
        if (!volumesFailed)
            bootGuid = ResolveProtectedPath(Environment.SystemDirectory, volumes, boot, winPe, failClosedWhenNoBacking: true);

        // Volumes of the running program: the host executable AND the application directory. They differ when the
        // app is started as "dotnet SecureErase.Cli.dll" (ProcessPath is dotnet.exe, the assemblies are elsewhere).
        var exeGuids = new List<string>();
        if (!volumesFailed)
        {
            string? processPath = Environment.ProcessPath;
            string baseDirectory = AppContext.BaseDirectory;
            if (string.IsNullOrEmpty(processPath) || string.IsNullOrEmpty(baseDirectory))
                exe.All = true;
            foreach (string? location in new[] { processPath, baseDirectory })
            {
                if (string.IsNullOrEmpty(location)) continue;
                if (ResolveProtectedPath(location, volumes, exe, winPe, failClosedWhenNoBacking: false) is { } guid)
                    exeGuids.Add(guid);
            }
        }

        // Page / swap / hibernation files.
        var pageVolumes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!volumesFailed)
        {
            FindPageFileVolumes(volumes, pageVolumes, page);
            foreach (VolumeProbe v in volumes)
                if (pageVolumes.Contains(v.GuidPath)) page.Add(v);
        }

        // A protected location on a VIRTUAL disk (mounted / natively booted VHD) really lives in a backing file on
        // some other disk, which is not traced. Fail closed: every disk carries the flag (not in Windows PE, which
        // runs from a RAM disk and must stay able to erase the internal disks).
        if (!volumesFailed && !winPe)
        {
            foreach (FlagSet flags in new[] { boot, exe, page })
            {
                if (!flags.All && flags.Disks.Any(IsVirtualDisk)) flags.All = true;
            }
        }

        // System partition the machine booted from.
        VolumeProbe? systemVolume = volumesFailed ? null : FindSystemVolume(volumes);
        bool systemResolved = systemVolume is { State: VolumeMapState.Mapped };

        // ---- disks --------------------------------------------------------------------------------------------------
        var candidates = new SortedSet<int>();
        if (onlyIndex is { } only)
        {
            candidates.Add(only);
        }
        else
        {
            for (int i = 0; i < MaxProbedDiskNumber; i++) candidates.Add(i);
            foreach (VolumeProbe v in volumes)
                foreach (int d in v.Disks) candidates.Add(d);
        }

        var facts = new List<DiskFacts>();
        int firstHardError = 0;
        foreach (int index in candidates)
        {
            DiskFacts? f = QueryDisk(index, out int openError);
            if (f is not null)
                facts.Add(f);
            else if (openError is not (Win32IoException.ErrorFileNotFound or ErrorPathNotFound) && firstHardError == 0)
                firstHardError = openError;
        }

        if (facts.Count == 0 && firstHardError != 0 && onlyIndex is null)
            throw new Win32IoException("CreateFile", firstHardError);

        var result = new List<DiskInfo>(facts.Count);
        foreach (DiskFacts f in facts)
        {
            bool hasBootable = f.Partitions.Any(p => p.IsEfiSystemPartition || (p.MbrType is not null && p.IsActive));
            bool layoutUnknown = f.PartitionStyle == PartitionStyle.Unknown;

            bool isSystemDisk;
            bool hasOtherBootable;
            if (volumesFailed)
            {
                isSystemDisk = true;
                hasOtherBootable = false;
            }
            else if (systemResolved)
            {
                isSystemDisk = systemVolume!.Disks.Contains(f.Index);
                hasOtherBootable = hasBootable && !isSystemDisk;
            }
            else if (winPe)
            {
                // Windows PE runs from RAM; an unresolved system partition must not block erasing internal disks.
                isSystemDisk = false;
                hasOtherBootable = hasBootable;
            }
            else
            {
                // The booted system partition is unknown: every disk that COULD hold it is protected.
                isSystemDisk = hasBootable || layoutUnknown;
                hasOtherBootable = false;
            }

            var diskVolumes = new List<VolumeInfo>();
            foreach (VolumeProbe v in volumes)
            {
                if (v.State != VolumeMapState.Mapped || !v.Disks.Contains(f.Index)) continue;
                diskVolumes.Add(new VolumeInfo
                {
                    VolumeGuidPath = v.GuidPath,
                    MountPoints = v.MountPoints,
                    Label = v.Label,
                    FileSystem = v.FileSystem,
                    SizeBytes = v.SizeBytes,
                    DiskIndexes = v.Disks,
                    IsBootVolume = bootGuid is not null && VolumeMapper.SamePath(v.GuidPath, bootGuid),
                    IsSystemVolume = systemVolume is not null && ReferenceEquals(v, systemVolume),
                    HasPageFile = pageVolumes.Contains(v.GuidPath),
                    HostsRunningExecutable = exeGuids.Any(g => VolumeMapper.SamePath(v.GuidPath, g)),
                });
            }

            bool? isSsd = f.SeekPenalty switch
            {
                false => true,
                true => false,
                null => f.BusType == BusType.Nvme || f.TrimEnabled == true ? true : null,
            };

            result.Add(new DiskInfo
            {
                Index = f.Index,
                DevicePath = DevicePath(f.Index),
                SizeBytes = f.SizeBytes,
                Vendor = f.Vendor,
                Model = f.Model,
                SerialNumber = f.Serial,
                FirmwareRevision = f.Revision,
                BusType = f.BusType,
                LogicalSectorSize = f.LogicalSectorSize,
                PhysicalSectorSize = f.PhysicalSectorSize,
                IsSsd = isSsd,
                TrimSupported = f.TrimEnabled,
                IsRemovable = f.RemovableMedia || f.Hotplug || f.BusType is BusType.Usb or BusType.Sd or BusType.Mmc or BusType.Ieee1394,
                IsReadOnly = f.ReadOnly,
                IsOffline = f.Offline,
                IsSystemDisk = isSystemDisk,
                IsBootDisk = boot.Contains(f.Index),
                HasPageFile = page.Contains(f.Index),
                HostsRunningExecutable = exe.Contains(f.Index),
                IsStoragePoolMember = f.Partitions.Any(p => p.IsStorageSpacesPartition),
                IsClustered = f.Clustered,
                // Fail closed: pool membership comes from the partition list, the Storage Spaces bus type and the
                // identity from the device descriptor. A successful RAW answer is known and stays erasable; a disk
                // without media (size 0) is refused as invalid anyway.
                IsProtectionStateUnknown = f.ClusterStateUnknown || !f.DescriptorKnown || (!f.LayoutKnown && f.SizeBytes > 0),
                LayoutId = f.LayoutId,
                IsDynamic = f.Partitions.Any(p => p.IsDynamicDiskPartition),
                HasOtherBootablePartition = hasOtherBootable,
                PartitionStyle = f.PartitionStyle,
                Partitions = f.Partitions,
                Volumes = diskVolumes,
            });
        }
        return result;
    }

    /// <summary>
    /// Resolves the volume containing <paramref name="path"/> and records its disks in <paramref name="flags"/>.
    /// Returns the volume GUID path when known. Unresolvable locations fail closed (all disks flagged), except in
    /// Windows PE, where the system and usually the tool itself run from a RAM disk that has no physical disk.
    /// </summary>
    private static string? ResolveProtectedPath(string path, List<VolumeProbe> volumes, FlagSet flags, bool winPe, bool failClosedWhenNoBacking)
    {
        VolumeMapper.PathVolume resolved;
        try
        {
            resolved = VolumeMapper.ResolvePathVolume(path);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException)
        {
            if (!winPe) flags.All = true;
            return null;
        }

        if (resolved.OnOpticalOrImage && !winPe)
        {
            // A CD-ROM type volume may be a mounted ISO image whose file lives on any disk: not traced, fail closed.
            flags.All = true;
            return null;
        }
        if (resolved.NotOnLocalDisk) return null;
        if (resolved.GuidPath is null)
        {
            if (!winPe) flags.All = true;
            return null;
        }

        VolumeProbe? volume = volumes.FirstOrDefault(v => VolumeMapper.SamePath(v.GuidPath, resolved.GuidPath));
        if (volume is null)
        {
            if (!winPe) flags.All = true;
            return resolved.GuidPath;
        }

        if (volume.State == VolumeMapState.NoDiskBacking && failClosedWhenNoBacking && !winPe)
            flags.All = true;
        else
            flags.Add(volume);
        return volume.GuidPath;
    }

    private const string MemoryManagementKey = @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";

    /// <summary>
    /// Finds volumes holding a page, swap or hibernation file: the active list in the registry (ExistingPageFiles,
    /// authoritative: an entry that cannot be matched to a volume fails closed), the configured list (PagingFiles) and
    /// the presence of pagefile.sys / swapfile.sys / hiberfil.sys in the root of every mount point.
    /// </summary>
    private static void FindPageFileVolumes(List<VolumeProbe> volumes, HashSet<string> pageVolumes, FlagSet page)
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(MemoryManagementKey);
            if (key is null)
            {
                page.All = true;
            }
            else
            {
                foreach (string entry in ReadMultiString(key, "ExistingPageFiles"))
                {
                    if (string.IsNullOrWhiteSpace(entry)) continue;
                    string? root = PageFileRoot(entry);
                    // An ACTIVE page file whose location cannot be parsed or matched to a volume may be on any disk.
                    if (root is null || !MarkVolumeByRoot(root, volumes, pageVolumes))
                        page.All = true;
                }
                foreach (string entry in ReadMultiString(key, "PagingFiles"))
                {
                    string? root = PageFileRoot(entry);
                    if (root is not null) MarkVolumeByRoot(root, volumes, pageVolumes);
                }
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            page.All = true;
        }

        string[] names = ["pagefile.sys", "swapfile.sys", "hiberfil.sys"];
        foreach (VolumeProbe v in volumes)
        {
            if (pageVolumes.Contains(v.GuidPath)) continue;
            foreach (string mountPoint in v.MountPoints)
            {
                bool found = false;
                foreach (string name in names)
                {
                    try
                    {
                        if (File.Exists(Path.Combine(mountPoint, name))) { found = true; break; }
                    }
                    catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
                    {
                        // File.Exists does not normally throw; the registry list above is the primary source.
                    }
                }
                if (found) { pageVolumes.Add(v.GuidPath); break; }
            }
        }
    }

    private static string[] ReadMultiString(RegistryKey key, string name) => key.GetValue(name) switch
    {
        string[] many => many,
        string one => [one],
        _ => [],
    };

    /// <summary><c>\??\C:\pagefile.sys</c> or <c>C:\pagefile.sys 0 0</c> → <c>C:\</c>; null for "?:\..." (system managed) / empty.</summary>
    private static string? PageFileRoot(string entry)
    {
        string s = entry.Trim();
        if (s.StartsWith(@"\??\", StringComparison.Ordinal)) s = s[4..];
        if (s.Length < 3 || !char.IsAsciiLetter(s[0]) || s[1] != ':' || s[2] != '\\') return null;
        return char.ToUpperInvariant(s[0]) + @":\";
    }

    private static bool MarkVolumeByRoot(string root, List<VolumeProbe> volumes, HashSet<string> pageVolumes)
    {
        VolumeProbe? volume = volumes.FirstOrDefault(v => v.MountPoints.Any(m => VolumeMapper.SamePath(m, root)));
        if (volume is null)
        {
            VolumeMapper.PathVolume resolved = VolumeMapper.ResolvePathVolume(root);
            if (resolved.NotOnLocalDisk) return true;
            if (resolved.GuidPath is not null)
                volume = volumes.FirstOrDefault(v => VolumeMapper.SamePath(v.GuidPath, resolved.GuidPath));
        }
        if (volume is null) return false;
        pageVolumes.Add(volume.GuidPath);
        return true;
    }

    /// <summary>The system partition (ESP / active partition) the machine booted from, as recorded by the kernel at
    /// boot in HKLM\SYSTEM\Setup\SystemPartition (an NT device name such as <c>\Device\HarddiskVolume1</c>).</summary>
    private static VolumeProbe? FindSystemVolume(List<VolumeProbe> volumes)
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\Setup");
            if (key?.GetValue("SystemPartition") is not string device || string.IsNullOrWhiteSpace(device))
                return null;
            device = device.Trim().TrimEnd('\\');
            return volumes.FirstOrDefault(v => v.NtDeviceName.Length > 0
                && string.Equals(v.NtDeviceName.TrimEnd('\\'), device, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }

    // =================================================================================================================
    // Per-disk queries
    // =================================================================================================================

    internal static string DevicePath(int index) =>
        @"\\.\PhysicalDrive" + index.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static DiskFacts? QueryDisk(int index, out int openError)
    {
        using SafeFileHandle handle = NativeMethods.Open(DevicePath(index), 0, 0, out openError);
        if (openError != 0) return null;

        var f = new DiskFacts { Index = index };
        QueryDeviceDescriptor(handle, f);
        QueryGeometry(handle, f);
        QueryAlignment(handle, f);
        f.SeekPenalty = QueryBooleanProperty(handle, NativeMethods.StorageDeviceSeekPenaltyProperty);
        f.TrimEnabled = QueryBooleanProperty(handle, NativeMethods.StorageDeviceTrimProperty);
        QueryHotplug(handle, f);
        QueryAttributes(handle, f);
        QueryLayout(handle, f);
        return f;
    }

    /// <summary>Reads the identity (serial, model, size, bus) of an already opened disk handle exactly the way the
    /// enumerator does, so it can be compared with <see cref="DiskInfo.Identity"/>.</summary>
    internal static DiskIdentity QueryIdentity(SafeFileHandle disk)
    {
        var f = new DiskFacts();
        QueryDeviceDescriptor(disk, f);
        QueryGeometry(disk, f);
        QueryLayout(disk, f);
        return new DiskIdentity(f.Serial, f.Model, f.SizeBytes, f.BusType) { LayoutId = f.LayoutId };
    }

    /// <summary>True when the disk is a file-backed virtual disk (a VHD/VHDX attached by Windows itself, bus type
    /// FileBackedVirtual). An unreadable descriptor counts as virtual (fail closed); a disk number that does not exist
    /// does not. Disks of a hypervisor guest report ordinary bus types and are not affected.</summary>
    private static bool IsVirtualDisk(int index)
    {
        using SafeFileHandle handle = NativeMethods.Open(DevicePath(index), 0, 0, out int openError);
        if (openError != 0) return openError is not (Win32IoException.ErrorFileNotFound or ErrorPathNotFound);
        var f = new DiskFacts { Index = index };
        QueryDeviceDescriptor(handle, f);
        return !f.DescriptorKnown || f.BusType == BusType.FileBackedVirtual;
    }

    /// <summary>Identifier from the partition table header, see <see cref="DiskIdentity.LayoutId"/>.</summary>
    internal static string FormatLayoutId(uint partitionStyle, uint mbrSignature, Guid gptDiskId) => partitionStyle switch
    {
        NativeMethods.PARTITION_STYLE_MBR => "MBR:" + mbrSignature.ToString("X8", System.Globalization.CultureInfo.InvariantCulture),
        NativeMethods.PARTITION_STYLE_GPT => "GPT:" + gptDiskId.ToString("D").ToUpperInvariant(),
        NativeMethods.PARTITION_STYLE_RAW => "RAW",
        _ => "",
    };

    /// <summary>IOCTL_DISK_IS_CLUSTERED failure codes that mean "this driver stack does not implement the query"
    /// (some USB, virtual and third-party stacks): the disk is not a cluster disk. Any other failure is unknown.</summary>
    internal static bool IsClusterQueryUnsupported(int win32Error) => win32Error is
        Win32IoException.ErrorInvalidFunction or Win32IoException.ErrorNotSupported or Win32IoException.ErrorInvalidParameter;

    private static unsafe void QueryDeviceDescriptor(SafeFileHandle handle, DiskFacts f)
    {
        NativeMethods.STORAGE_PROPERTY_QUERY query = default;
        query.PropertyId = NativeMethods.StorageDeviceProperty;
        query.QueryType = NativeMethods.PropertyStandardQuery;

        int size = 1024;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            byte* buffer = (byte*)NativeMemory.AllocZeroed((nuint)size);
            try
            {
                int error = NativeMethods.Ioctl(handle, NativeMethods.IOCTL_STORAGE_QUERY_PROPERTY, &query,
                    NativeMethods.SizeOfStoragePropertyQuery, buffer, size, out uint returned);
                if (error != 0 || returned < NativeMethods.SizeOfStorageDeviceDescriptor - 4) return;

                var d = (NativeMethods.STORAGE_DEVICE_DESCRIPTOR*)buffer;
                if (d->Size > size && d->Size <= 64 * 1024 && attempt == 0)
                {
                    size = (int)d->Size;
                    continue;
                }

                int valid = (int)Math.Min(returned, (uint)size);
                f.RemovableMedia = d->RemovableMedia != 0;
                f.BusType = d->BusType <= (uint)BusType.Ufs ? (BusType)d->BusType : BusType.Unknown;
                f.Vendor = ReadAnsi(buffer, valid, d->VendorIdOffset);
                f.Model = ReadAnsi(buffer, valid, d->ProductIdOffset);
                f.Revision = ReadAnsi(buffer, valid, d->ProductRevisionOffset);
                f.Serial = ReadAnsi(buffer, valid, d->SerialNumberOffset);
                f.DescriptorKnown = true;
                return;
            }
            finally
            {
                NativeMemory.Free(buffer);
            }
        }
    }

    /// <summary>Reads a NUL-terminated ASCII string at <paramref name="offset"/>; 0 / out-of-range offsets mean "absent".</summary>
    private static unsafe string ReadAnsi(byte* buffer, int valid, uint offset)
    {
        if (offset == 0 || offset >= (uint)valid) return "";
        int start = (int)offset;
        int end = start;
        while (end < valid && buffer[end] != 0) end++;
        var sb = new StringBuilder(end - start);
        for (int i = start; i < end; i++)
        {
            byte b = buffer[i];
            sb.Append(b is >= 0x20 and < 0x7F ? (char)b : ' ');
        }
        return sb.ToString().Trim();
    }

    private static unsafe void QueryGeometry(SafeFileHandle handle, DiskFacts f)
    {
        // DISK_GEOMETRY_EX is followed by variable partition/detection data; give the driver room for it.
        const int size = 256;
        byte* buffer = stackalloc byte[size];
        new Span<byte>(buffer, size).Clear();
        int error = NativeMethods.Ioctl(handle, NativeMethods.IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, null, 0, buffer, size, out uint returned);
        if (error != 0 || returned < 32) return;
        var g = (NativeMethods.DISK_GEOMETRY_EX*)buffer;
        if (g->DiskSize > 0) f.SizeBytes = g->DiskSize;
        if (IsValidSectorSize(g->BytesPerSector))
        {
            f.LogicalSectorSize = (int)g->BytesPerSector;
            f.PhysicalSectorSize = (int)g->BytesPerSector;
        }
    }

    private static unsafe void QueryAlignment(SafeFileHandle handle, DiskFacts f)
    {
        NativeMethods.STORAGE_PROPERTY_QUERY query = default;
        query.PropertyId = NativeMethods.StorageAccessAlignmentProperty;
        query.QueryType = NativeMethods.PropertyStandardQuery;
        NativeMethods.STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR d = default;
        int error = NativeMethods.Ioctl(handle, NativeMethods.IOCTL_STORAGE_QUERY_PROPERTY, &query, NativeMethods.SizeOfStoragePropertyQuery,
            &d, NativeMethods.SizeOfStorageAccessAlignmentDescriptor, out uint returned);
        if (error != 0 || returned < NativeMethods.SizeOfStorageAccessAlignmentDescriptor) return;

        if (IsValidSectorSize(d.BytesPerLogicalSector))
        {
            f.LogicalSectorSize = (int)d.BytesPerLogicalSector;
            if (f.PhysicalSectorSize < f.LogicalSectorSize) f.PhysicalSectorSize = f.LogicalSectorSize;
        }
        if (IsValidSectorSize(d.BytesPerPhysicalSector) && d.BytesPerPhysicalSector >= (uint)f.LogicalSectorSize)
            f.PhysicalSectorSize = (int)d.BytesPerPhysicalSector;
    }

    private static bool IsValidSectorSize(uint value) =>
        value is >= 512 and <= 1024 * 1024 && System.Numerics.BitOperations.IsPow2(value);

    /// <summary>Seek-penalty / TRIM descriptors share the layout {Version, Size, BOOLEAN}. Null = query failed (unknown).</summary>
    private static unsafe bool? QueryBooleanProperty(SafeFileHandle handle, uint propertyId)
    {
        NativeMethods.STORAGE_PROPERTY_QUERY query = default;
        query.PropertyId = propertyId;
        query.QueryType = NativeMethods.PropertyStandardQuery;
        NativeMethods.DEVICE_TRIM_DESCRIPTOR d = default;
        int error = NativeMethods.Ioctl(handle, NativeMethods.IOCTL_STORAGE_QUERY_PROPERTY, &query, NativeMethods.SizeOfStoragePropertyQuery,
            &d, NativeMethods.SizeOfDeviceTrimDescriptor, out uint returned);
        if (error != 0 || returned < 9) return null;
        return d.TrimEnabled != 0;
    }

    private static unsafe void QueryHotplug(SafeFileHandle handle, DiskFacts f)
    {
        NativeMethods.STORAGE_HOTPLUG_INFO info = default;
        int error = NativeMethods.Ioctl(handle, NativeMethods.IOCTL_STORAGE_GET_HOTPLUG_INFO, null, 0, &info,
            NativeMethods.SizeOfStorageHotplugInfo, out uint returned);
        if (error != 0 || returned < NativeMethods.SizeOfStorageHotplugInfo) return;
        f.Hotplug = info.DeviceHotplug != 0 || info.MediaHotplug != 0;
        if (info.MediaRemovable != 0) f.RemovableMedia = true;
    }

    private static unsafe void QueryAttributes(SafeFileHandle handle, DiskFacts f)
    {
        NativeMethods.GET_DISK_ATTRIBUTES attributes = default;
        int error = NativeMethods.Ioctl(handle, NativeMethods.IOCTL_DISK_GET_DISK_ATTRIBUTES, null, 0, &attributes,
            NativeMethods.SizeOfGetDiskAttributes, out uint returned);
        if (error == 0 && returned >= NativeMethods.SizeOfGetDiskAttributes)
        {
            f.Offline = (attributes.Attributes & NativeMethods.DISK_ATTRIBUTE_OFFLINE) != 0;
            f.ReadOnly = (attributes.Attributes & NativeMethods.DISK_ATTRIBUTE_READ_ONLY) != 0;
        }

        if (NativeMethods.Ioctl(handle, NativeMethods.IOCTL_DISK_IS_WRITABLE) == Win32IoException.ErrorWriteProtect)
            f.ReadOnly = true;

        byte clustered = 0;
        error = NativeMethods.Ioctl(handle, NativeMethods.IOCTL_DISK_IS_CLUSTERED, null, 0, &clustered, 1, out returned);
        if (error == 0 && returned >= 1) f.Clustered = clustered != 0;
        else if (!IsClusterQueryUnsupported(error)) f.ClusterStateUnknown = true; // includes TRUE with no data
    }

    private static unsafe void QueryLayout(SafeFileHandle handle, DiskFacts f)
    {
        int size = NativeMethods.SizeOfDriveLayoutInformationExHeader + NativeMethods.SizeOfPartitionInformationEx * 128;
        while (true)
        {
            byte* buffer = (byte*)NativeMemory.AllocZeroed((nuint)size);
            try
            {
                int error = NativeMethods.Ioctl(handle, NativeMethods.IOCTL_DISK_GET_DRIVE_LAYOUT_EX, null, 0, buffer, size, out uint returned);
                if (error == 0)
                {
                    if (returned < NativeMethods.SizeOfDriveLayoutInformationExHeader) return;
                    var header = (NativeMethods.DRIVE_LAYOUT_INFORMATION_EX_HEADER*)buffer;
                    long available = ((long)returned - NativeMethods.SizeOfDriveLayoutInformationExHeader) / NativeMethods.SizeOfPartitionInformationEx;
                    if (header->PartitionCount > available) return; // truncated: leave the layout "Unknown"

                    var partitions = new List<PartitionInfo>();
                    var entries = (NativeMethods.PARTITION_INFORMATION_EX*)(buffer + NativeMethods.SizeOfDriveLayoutInformationExHeader);
                    for (uint i = 0; i < header->PartitionCount; i++)
                    {
                        NativeMethods.PARTITION_INFORMATION_EX* e = &entries[i];
                        if (e->PartitionStyle == NativeMethods.PARTITION_STYLE_MBR)
                        {
                            if (e->MbrPartitionType == 0) continue; // PARTITION_ENTRY_UNUSED
                            partitions.Add(new PartitionInfo
                            {
                                Number = (int)e->PartitionNumber,
                                StartingOffset = e->StartingOffset,
                                LengthBytes = e->PartitionLength,
                                MbrType = e->MbrPartitionType,
                                IsActive = e->MbrBootIndicator != 0,
                            });
                        }
                        else if (e->PartitionStyle == NativeMethods.PARTITION_STYLE_GPT)
                        {
                            if (e->PartitionLength == 0 && e->GptPartitionType == Guid.Empty) continue;
                            var name = new ReadOnlySpan<char>(e->GptName, 36);
                            int nul = name.IndexOf('\0');
                            partitions.Add(new PartitionInfo
                            {
                                Number = (int)e->PartitionNumber,
                                StartingOffset = e->StartingOffset,
                                LengthBytes = e->PartitionLength,
                                GptType = e->GptPartitionType,
                                Name = new string(nul >= 0 ? name[..nul] : name).Trim(),
                            });
                        }
                    }

                    f.PartitionStyle = header->PartitionStyle switch
                    {
                        NativeMethods.PARTITION_STYLE_MBR => PartitionStyle.Mbr,
                        NativeMethods.PARTITION_STYLE_GPT => PartitionStyle.Gpt,
                        NativeMethods.PARTITION_STYLE_RAW => PartitionStyle.Raw,
                        _ => PartitionStyle.Unknown,
                    };
                    f.Partitions = partitions;
                    f.LayoutId = FormatLayoutId(header->PartitionStyle, header->MbrSignature, header->GptDiskId);
                    f.LayoutKnown = f.PartitionStyle != PartitionStyle.Unknown;
                    return;
                }
                if (error != Win32IoException.ErrorInsufficientBuffer && error != Win32IoException.ErrorMoreData) return;
            }
            finally
            {
                NativeMemory.Free(buffer);
            }

            if (size >= 4 * 1024 * 1024) return;
            size *= 4;
        }
    }
}
