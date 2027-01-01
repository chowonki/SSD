namespace SecureErase.Core;

/// <summary>
/// Reasons a disk can NEVER be erased by this tool. Any non-zero value makes <see cref="DiskInfo.IsProtected"/> true.
/// There is no override (no "force" flag) for any of these.
/// </summary>
[Flags]
public enum DiskProtection
{
    None = 0,
    /// <summary>Disk contains the system partition the machine booted from (ESP / active partition).</summary>
    SystemDisk = 1 << 0,
    /// <summary>Disk contains the running Windows installation (%SystemRoot%).</summary>
    BootDisk = 1 << 1,
    /// <summary>Disk holds a page file, swap file or hibernation file.</summary>
    PageFile = 1 << 2,
    /// <summary>Disk holds the running SecureErase executable.</summary>
    RunningExecutable = 1 << 3,
    /// <summary>Disk is a Storage Spaces virtual disk (<see cref="BusType.StorageSpaces"/>), not a physical drive.</summary>
    StorageSpacesVirtualDisk = 1 << 4,
    /// <summary>Disk is a member of a Storage Spaces pool.</summary>
    StoragePoolMember = 1 << 5,
    /// <summary>Disk is a failover-cluster disk.</summary>
    Clustered = 1 << 6,
    /// <summary>A query needed to rule out one of the reasons above failed (partition layout, device descriptor or
    /// cluster state unreadable): the disk is treated as protected until the information can be read.</summary>
    StateUnknown = 1 << 7,
}

/// <summary>
/// The stable identity of a physical disk, captured when the user selects it and re-validated
/// immediately before any destructive action (disk numbers are not persistent across hot-plug/reboot).
/// </summary>
/// <param name="SerialNumber">Trimmed serial number; may be empty when the device reports none.</param>
/// <param name="Model">Trimmed model string; may be empty.</param>
/// <param name="SizeBytes">Disk length in bytes.</param>
/// <param name="BusType">Bus type.</param>
public sealed record DiskIdentity(string SerialNumber, string Model, long SizeBytes, BusType BusType)
{
    /// <summary>
    /// Identifier taken from the partition table: <c>GPT:{disk GUID}</c>, <c>MBR:signature</c>, <c>RAW</c>, or empty
    /// when the layout could not be read. It tells apart same-model disks that report no (or a shared) serial number.
    /// It is a supplement, not a unique key: RAW disks have none and cloned disks share it.
    /// </summary>
    public string LayoutId { get; init; } = "";

    /// <summary>True when every component is identical (ordinal string comparison).</summary>
    public bool Matches(DiskIdentity? other) =>
        other is not null
        && string.Equals(LayoutId, other.LayoutId, StringComparison.Ordinal)
        && string.Equals(SerialNumber, other.SerialNumber, StringComparison.Ordinal)
        && string.Equals(Model, other.Model, StringComparison.Ordinal)
        && SizeBytes == other.SizeBytes
        && BusType == other.BusType;
}

/// <summary>
/// Immutable snapshot of one physical disk (<c>\\.\PhysicalDriveN</c>) taken by <see cref="IDiskEnumerator"/>.
/// All strings are trimmed; missing strings are empty (never null).
/// </summary>
public sealed record DiskInfo
{
    /// <summary>Windows physical drive number N (not persistent across reboot / re-plug).</summary>
    public required int Index { get; init; }

    /// <summary>Device path, e.g. <c>\\.\PhysicalDrive1</c>.</summary>
    public required string DevicePath { get; init; }

    /// <summary>Total disk length in bytes (IOCTL_DISK_GET_LENGTH_INFO / geometry DiskSize).</summary>
    public required long SizeBytes { get; init; }

    /// <summary>Vendor id string; often empty for ATA/NVMe.</summary>
    public string Vendor { get; init; } = "";
    /// <summary>Product / model string.</summary>
    public string Model { get; init; } = "";
    /// <summary>Serial number exactly as reported by STORAGE_DEVICE_DESCRIPTOR, trimmed.</summary>
    public string SerialNumber { get; init; } = "";
    /// <summary>Firmware / product revision.</summary>
    public string FirmwareRevision { get; init; } = "";

    public BusType BusType { get; init; } = BusType.Unknown;

    /// <summary>Logical sector size in bytes (I/O offset and length granularity). Typically 512 or 4096.</summary>
    public int LogicalSectorSize { get; init; } = 512;
    /// <summary>Physical sector size in bytes (buffer alignment). &gt;= <see cref="LogicalSectorSize"/>.</summary>
    public int PhysicalSectorSize { get; init; } = 512;

    /// <summary>True = solid state, false = rotating, null = could not be determined
    /// (a failed seek-penalty/TRIM query is "unknown", never "HDD").</summary>
    public bool? IsSsd { get; init; }

    /// <summary>OS reports TRIM enabled for the device (DEVICE_TRIM_DESCRIPTOR); null when the query failed.</summary>
    public bool? TrimSupported { get; init; }

    /// <summary>Removable media or hot-pluggable external device (USB etc.).</summary>
    public bool IsRemovable { get; init; }

    /// <summary>Disk attribute READ_ONLY is set or media is write protected. Erase is refused (not a "protection", just impossible).</summary>
    public bool IsReadOnly { get; init; }

    /// <summary>Disk attribute OFFLINE is set.</summary>
    public bool IsOffline { get; init; }

    /// <summary>Contains the system partition the machine booted from (ESP on UEFI, active partition on BIOS).</summary>
    public bool IsSystemDisk { get; init; }
    /// <summary>Contains the running Windows installation (%SystemRoot%).</summary>
    public bool IsBootDisk { get; init; }
    /// <summary>Holds a page file, swap file or hibernation file.</summary>
    public bool HasPageFile { get; init; }
    /// <summary>Holds the running executable.</summary>
    public bool HostsRunningExecutable { get; init; }
    /// <summary>Member of a Storage Spaces pool.</summary>
    public bool IsStoragePoolMember { get; init; }
    /// <summary>Failover-cluster disk.</summary>
    public bool IsClustered { get; init; }

    /// <summary>A safety-relevant query failed (partition layout, device descriptor or cluster state), so pool
    /// membership / cluster ownership / identity cannot be ruled out. Protected until it can be read.</summary>
    public bool IsProtectionStateUnknown { get; init; }

    /// <summary>Partition-table identifier (see <see cref="DiskIdentity.LayoutId"/>); empty when unknown.</summary>
    public string LayoutId { get; init; } = "";

    /// <summary>Dynamic (LDM) disk: its volumes may span other disks. Not protected, but a strong warning.</summary>
    public bool IsDynamic { get; init; }

    /// <summary>Has an EFI system partition or an active MBR partition that is NOT the one booted from
    /// (possibly another OS installation). Not protected, but a strong warning.</summary>
    public bool HasOtherBootablePartition { get; init; }

    public PartitionStyle PartitionStyle { get; init; } = PartitionStyle.Unknown;

    /// <summary>Partition table entries (empty for RAW disks or when the layout query failed).</summary>
    public IReadOnlyList<PartitionInfo> Partitions { get; init; } = [];

    /// <summary>Every volume with at least one extent on this disk.</summary>
    public IReadOnlyList<VolumeInfo> Volumes { get; init; } = [];

    // ---- computed -------------------------------------------------------------------------

    /// <summary>The set of reasons this disk is protected; <see cref="DiskProtection.None"/> when erasable.</summary>
    public DiskProtection Protection
    {
        get
        {
            var p = DiskProtection.None;
            if (IsSystemDisk) p |= DiskProtection.SystemDisk;
            if (IsBootDisk) p |= DiskProtection.BootDisk;
            if (HasPageFile) p |= DiskProtection.PageFile;
            if (HostsRunningExecutable) p |= DiskProtection.RunningExecutable;
            if (BusType == BusType.StorageSpaces) p |= DiskProtection.StorageSpacesVirtualDisk;
            if (IsStoragePoolMember) p |= DiskProtection.StoragePoolMember;
            if (IsClustered) p |= DiskProtection.Clustered;
            if (IsProtectionStateUnknown) p |= DiskProtection.StateUnknown;
            return p;
        }
    }

    /// <summary>True when the disk must never be erased. Enforced by <see cref="ISafetyPolicy"/> with no override.</summary>
    public bool IsProtected => Protection != DiskProtection.None;

    /// <summary>Korean explanation of why the disk is protected (all reasons, joined); empty when not protected.</summary>
    public string ProtectedReason => Strings.DescribeProtection(Protection);

    /// <summary>Identity used for re-validation right before destruction.</summary>
    public DiskIdentity Identity => new(SerialNumber, Model, SizeBytes, BusType) { LayoutId = LayoutId };

    /// <summary>All drive letters of all volumes on this disk, e.g. <c>["D:", "E:"]</c>.</summary>
    public IReadOnlyList<string> DriveLetters => Volumes.SelectMany(v => v.DriveLetters).Distinct().Order().ToArray();

    /// <summary>One-line display text: <c>디스크 1: Samsung SSD 980 PRO 1TB (931.5 GB, NVMe) [D:, E:]</c>.</summary>
    public string DisplayName
    {
        get
        {
            string name = string.Join(" ", new[] { Vendor, Model }.Where(s => !string.IsNullOrWhiteSpace(s)));
            if (name.Length == 0) name = Strings.UnknownModel;
            var letters = DriveLetters;
            string suffix = letters.Count > 0 ? $" [{string.Join(", ", letters)}]" : "";
            return $"{Strings.DiskLabel(Index)}: {name} ({Strings.FormatSize(SizeBytes)}, {BusType}){suffix}";
        }
    }
}
