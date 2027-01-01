using System.Buffers.Binary;

namespace SecureErase.Core;

/// <summary>Decoded NVMe Identify Namespace data (CNS 00h, 4096 bytes).</summary>
public sealed record NvmeIdentifyNamespace
{
    public const int DataLength = 4096;

    /// <summary>Bytes 0-7: namespace size in logical blocks.</summary>
    public ulong Nsze { get; init; }
    /// <summary>Bytes 8-15: namespace capacity in logical blocks.</summary>
    public ulong Ncap { get; init; }
    /// <summary>Bytes 16-23: namespace utilization in logical blocks.</summary>
    public ulong Nuse { get; init; }
    /// <summary>Byte 25: number of LBA formats (0-based).</summary>
    public byte Nlbaf { get; init; }
    /// <summary>Byte 26: formatted LBA size.</summary>
    public byte Flbas { get; init; }
    /// <summary>Byte 29: end-to-end data protection type settings.</summary>
    public byte Dps { get; init; }
    /// <summary>Byte 32: format progress indicator.</summary>
    public byte Fpi { get; init; }
    /// <summary>Bytes 48-63: NVM capacity of this namespace in bytes (0 when not reported).</summary>
    public UInt128 NvmCapacity { get; init; }
    /// <summary>LBADS of the current LBA format (block size = 2^LBADS); 0 when unreadable.</summary>
    public byte LbaDataSizeShift { get; init; }
    /// <summary>Metadata size of the current LBA format in bytes.</summary>
    public ushort MetadataSize { get; init; }

    /// <summary>FLBAS bits 3:0: index of the LBA format in use.</summary>
    public int LbaFormatIndex => Flbas & 0x0F;

    /// <summary>Byte 82 (NVMe 2.0): number of unique-attribute LBA formats (NULBAF).</summary>
    public byte Nulbaf { get; init; }

    /// <summary>
    /// True when the namespace may use the NVMe 2.0 extended LBA format index: FLBAS bits 6:5 (upper two index bits)
    /// are non-zero, or more than 16 formats are reported (NLBAF is zero based). For such a namespace
    /// <see cref="LbaFormatIndex"/>, the LBAF table entry read by <see cref="Parse"/> and <see cref="BuildFormatCdw10"/>
    /// (which has no LBAFU bits) do not describe the current format, so a Format NVM built from them could silently
    /// change the block / metadata size. Callers must not format such a namespace.
    /// </summary>
    public bool UsesExtendedLbaFormatIndex => (Flbas & 0x60) != 0 || Nlbaf + Nulbaf >= 16;
    /// <summary>FLBAS bit 4: metadata is transferred at the end of the data LBA (extended LBA).</summary>
    public bool MetadataInExtendedLba => (Flbas & 0x10) != 0;
    /// <summary>DPS bits 2:0: enabled protection information type (0 = none).</summary>
    public int ProtectionInfoType => Dps & 0x07;
    /// <summary>DPS bit 3: protection information is in the first bytes of the metadata.</summary>
    public bool ProtectionInfoFirst => (Dps & 0x08) != 0;
    /// <summary>FPI bit 7: the namespace reports format progress.</summary>
    public bool FormatProgressSupported => (Fpi & 0x80) != 0;
    /// <summary>FPI bits 6:0: percentage that REMAINS to be formatted (0 = done / not formatting).</summary>
    public int FormatPercentRemaining => Fpi & 0x7F;
    /// <summary>Logical block size in bytes; 0 when LBADS is implausible.</summary>
    public long LogicalBlockSize => LbaDataSizeShift is >= 9 and <= 31 ? 1L << LbaDataSizeShift : 0;

    /// <summary>
    /// CDW10 of a Format NVM command that keeps the current LBA format, metadata and protection settings and only
    /// sets the secure erase setting: LBAF 3:0, MSET bit 4, PI 7:5, PIL bit 8, SES 11:9.
    /// </summary>
    /// <param name="secureEraseSetting">1 = user data erase, 2 = cryptographic erase.</param>
    public uint BuildFormatCdw10(int secureEraseSetting)
    {
        if (secureEraseSetting is < 0 or > 7) throw new ArgumentOutOfRangeException(nameof(secureEraseSetting));
        if (UsesExtendedLbaFormatIndex)
            throw new InvalidOperationException("The namespace uses an extended LBA format index; the current format cannot be preserved.");
        uint cdw10 = (uint)LbaFormatIndex;
        if (MetadataInExtendedLba) cdw10 |= 1u << 4;
        cdw10 |= (uint)ProtectionInfoType << 5;
        if (ProtectionInfoFirst) cdw10 |= 1u << 8;
        cdw10 |= (uint)secureEraseSetting << 9;
        return cdw10;
    }

    /// <exception cref="ArgumentException">Fewer than 4096 bytes.</exception>
    public static NvmeIdentifyNamespace Parse(ReadOnlySpan<byte> data4096)
    {
        if (data4096.Length < DataLength)
            throw new ArgumentException("Identify Namespace data must be 4096 bytes.", nameof(data4096));
        byte flbas = data4096[26];
        uint lbaf = BinaryPrimitives.ReadUInt32LittleEndian(data4096.Slice(128 + ((flbas & 0x0F) * 4), 4));
        return new NvmeIdentifyNamespace
        {
            Nsze = BinaryPrimitives.ReadUInt64LittleEndian(data4096),
            Ncap = BinaryPrimitives.ReadUInt64LittleEndian(data4096.Slice(8, 8)),
            Nuse = BinaryPrimitives.ReadUInt64LittleEndian(data4096.Slice(16, 8)),
            Nlbaf = data4096[25],
            Flbas = flbas,
            Dps = data4096[29],
            Nulbaf = data4096[82],
            Fpi = data4096[32],
            NvmCapacity = BinaryPrimitives.ReadUInt128LittleEndian(data4096.Slice(48, 16)),
            MetadataSize = (ushort)(lbaf & 0xFFFF),
            LbaDataSizeShift = (byte)((lbaf >> 16) & 0xFF),
        };
    }
}
