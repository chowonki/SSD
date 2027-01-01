namespace SecureErase.Core;

/// <summary>
/// Storage bus type. Numeric values are identical to the Windows <c>STORAGE_BUS_TYPE</c> enumeration
/// (winioctl.h) so the native layer may cast directly. Unknown/new values must map to <see cref="Unknown"/>.
/// </summary>
public enum BusType
{
    Unknown = 0,
    Scsi = 1,
    Atapi = 2,
    Ata = 3,
    Ieee1394 = 4,
    Ssa = 5,
    FibreChannel = 6,
    Usb = 7,
    Raid = 8,
    Iscsi = 9,
    Sas = 10,
    Sata = 11,
    Sd = 12,
    Mmc = 13,
    /// <summary>Virtual disk (e.g. VHD attached by the OS).</summary>
    Virtual = 14,
    FileBackedVirtual = 15,
    /// <summary>Storage Spaces virtual disk. Always protected (see <see cref="DiskProtection.StorageSpacesVirtualDisk"/>).</summary>
    StorageSpaces = 16,
    Nvme = 17,
    Scm = 18,
    Ufs = 19,
}

/// <summary>Partition table style. Values 0..2 match Windows <c>PARTITION_STYLE</c>.</summary>
public enum PartitionStyle
{
    Mbr = 0,
    Gpt = 1,
    /// <summary>No recognizable partition table (uninitialized disk).</summary>
    Raw = 2,
    /// <summary>The layout could not be queried.</summary>
    Unknown = 255,
}
