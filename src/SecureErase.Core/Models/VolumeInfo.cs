namespace SecureErase.Core;

/// <summary>
/// A mounted-volume device that has at least one extent on a physical disk.
/// Volumes are always enumerated by volume GUID (never only by drive letter), so letterless
/// volumes (EFI system partition, recovery) are included.
/// </summary>
public sealed record VolumeInfo
{
    /// <summary>Volume GUID path WITH trailing backslash, e.g. <c>\\?\Volume{GUID}\</c>.
    /// To open the volume device the trailing backslash must be stripped.</summary>
    public required string VolumeGuidPath { get; init; }

    /// <summary>All mount points (drive-letter roots such as <c>C:\</c> and mounted folders). May be empty.</summary>
    public IReadOnlyList<string> MountPoints { get; init; } = [];

    /// <summary>Volume label; empty when none or unreadable.</summary>
    public string Label { get; init; } = "";

    /// <summary>File system name (e.g. "NTFS", "FAT32"); empty when RAW or unreadable (e.g. locked BitLocker).</summary>
    public string FileSystem { get; init; } = "";

    /// <summary>Total volume size in bytes; 0 when unknown.</summary>
    public long SizeBytes { get; init; }

    /// <summary>Indexes of ALL physical disks holding an extent of this volume (includes the owning disk).
    /// More than one entry means a spanned/striped/mirrored volume: erasing one member destroys the whole volume.</summary>
    public IReadOnlyList<int> DiskIndexes { get; init; } = [];

    /// <summary>True when this volume contains the running Windows directory (%SystemRoot%).</summary>
    public bool IsBootVolume { get; init; }

    /// <summary>True when this volume is the system partition used to boot (EFI system partition or active MBR partition).</summary>
    public bool IsSystemVolume { get; init; }

    /// <summary>True when a page file, swap file or hibernation file is (or appears to be) on this volume.</summary>
    public bool HasPageFile { get; init; }

    /// <summary>True when the running executable (Environment.ProcessPath) resides on this volume.</summary>
    public bool HostsRunningExecutable { get; init; }

    /// <summary>Drive letters only, e.g. <c>["C:"]</c>, derived from <see cref="MountPoints"/>.</summary>
    public IReadOnlyList<string> DriveLetters =>
        MountPoints.Where(m => m.Length is 2 or 3 && char.IsAsciiLetter(m[0]) && m[1] == ':')
                   .Select(m => m[..2].ToUpperInvariant())
                   .ToArray();

    /// <summary>True when the volume has extents on more than one physical disk.</summary>
    public bool SpansMultipleDisks => DiskIndexes.Distinct().Count() > 1;

    /// <summary>Short display text such as <c>C: (Windows, NTFS)</c>; falls back to the GUID path.</summary>
    public string DisplayName
    {
        get
        {
            var letters = DriveLetters;
            string head = letters.Count > 0 ? string.Join(", ", letters) : (MountPoints.Count > 0 ? MountPoints[0] : VolumeGuidPath);
            string detail = string.Join(", ", new[] { Label, FileSystem }.Where(s => !string.IsNullOrWhiteSpace(s)));
            return detail.Length > 0 ? $"{head} ({detail})" : head;
        }
    }
}

/// <summary>One partition table entry as reported by IOCTL_DISK_GET_DRIVE_LAYOUT_EX (unused MBR slots are omitted).</summary>
public sealed record PartitionInfo
{
    /// <summary>1-based partition number as reported by Windows.</summary>
    public required int Number { get; init; }
    /// <summary>Byte offset of the partition from the start of the disk.</summary>
    public required long StartingOffset { get; init; }
    /// <summary>Partition length in bytes.</summary>
    public required long LengthBytes { get; init; }
    /// <summary>MBR partition type byte; null on GPT.</summary>
    public byte? MbrType { get; init; }
    /// <summary>MBR active flag (BootIndicator); false on GPT.</summary>
    public bool IsActive { get; init; }
    /// <summary>GPT partition type GUID; null on MBR.</summary>
    public Guid? GptType { get; init; }
    /// <summary>GPT partition name; empty on MBR.</summary>
    public string Name { get; init; } = "";

    /// <summary>GPT EFI System Partition type GUID.</summary>
    public static readonly Guid EfiSystemPartitionGuid = new("c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
    /// <summary>GPT Microsoft Reserved partition type GUID.</summary>
    public static readonly Guid MicrosoftReservedGuid = new("e3c9e316-0b5c-4db8-817d-f92df00215ae");
    /// <summary>GPT LDM (dynamic disk) metadata partition type GUID.</summary>
    public static readonly Guid LdmMetadataGuid = new("5808c8aa-7e8f-42e0-85d2-e1e90434cfb3");
    /// <summary>GPT LDM (dynamic disk) data partition type GUID.</summary>
    public static readonly Guid LdmDataGuid = new("af9b60a0-1431-4f62-bc68-3311714a69ad");
    /// <summary>GPT Storage Spaces pool member partition type GUID.</summary>
    public static readonly Guid StorageSpacesGuid = new("e75caf8f-f680-4cee-afa3-b001e56efc2d");
    /// <summary>MBR partition type of a dynamic (LDM) disk.</summary>
    public const byte MbrLdmType = 0x42;

    /// <summary>True for a GPT EFI System Partition.</summary>
    public bool IsEfiSystemPartition => GptType == EfiSystemPartitionGuid;
    /// <summary>True for a dynamic-disk (LDM) partition, MBR or GPT.</summary>
    public bool IsDynamicDiskPartition => MbrType == MbrLdmType || GptType == LdmMetadataGuid || GptType == LdmDataGuid;
    /// <summary>True for a Storage Spaces pool member partition.</summary>
    public bool IsStorageSpacesPartition => GptType == StorageSpacesGuid;
}
