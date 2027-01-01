using System.Buffers.Binary;
using System.Text;

namespace SecureErase.Core;

/// <summary>Decoded NVMe Identify Controller data (CNS 01h, 4096 bytes).</summary>
public sealed record NvmeIdentifyController
{
    public const int DataLength = 4096;

    /// <summary>Bytes 0-1: PCI vendor id.</summary>
    public ushort VendorId { get; init; }
    /// <summary>Bytes 4-23.</summary>
    public string SerialNumber { get; init; } = "";
    /// <summary>Bytes 24-63.</summary>
    public string ModelNumber { get; init; } = "";
    /// <summary>Bytes 64-71.</summary>
    public string FirmwareRevision { get; init; } = "";

    /// <summary>Bytes 256-257: Optional Admin Command Support.</summary>
    public ushort Oacs { get; init; }
    /// <summary>OACS bit 1: Format NVM supported.</summary>
    public bool FormatNvmSupported => (Oacs & 0x0002) != 0;
    /// <summary>OACS bit 3: Namespace Management supported (TNVMCAP / UNVMCAP are then valid).</summary>
    public bool NamespaceManagementSupported => (Oacs & 0x0008) != 0;

    /// <summary>Bytes 280-295: total NVM capacity in bytes.</summary>
    public UInt128 TotalNvmCapacity { get; init; }
    /// <summary>Bytes 296-311: unallocated NVM capacity in bytes.</summary>
    public UInt128 UnallocatedNvmCapacity { get; init; }

    /// <summary>Bytes 328-331: Sanitize Capabilities.</summary>
    public uint Sanicap { get; init; }
    /// <summary>SANICAP bit 0.</summary>
    public bool CryptoEraseSanitizeSupported => (Sanicap & 0x1) != 0;
    /// <summary>SANICAP bit 1.</summary>
    public bool BlockEraseSanitizeSupported => (Sanicap & 0x2) != 0;
    /// <summary>SANICAP bit 2.</summary>
    public bool OverwriteSanitizeSupported => (Sanicap & 0x4) != 0;
    /// <summary>Any of SANICAP bits 0-2.</summary>
    public bool SanitizeSupported => (Sanicap & 0x7) != 0;

    /// <summary>Bytes 516-519: number of namespaces (maximum valid NSID).</summary>
    public uint NumberOfNamespaces { get; init; }

    /// <summary>Byte 524: Format NVM Attributes.</summary>
    public byte Fna { get; init; }
    /// <summary>FNA bit 0: a format applies to all namespaces.</summary>
    public bool FormatAppliesToAllNamespaces => (Fna & 0x01) != 0;
    /// <summary>FNA bit 1: a secure erase (as part of a format) applies to all namespaces.</summary>
    public bool SecureEraseAppliesToAllNamespaces => (Fna & 0x02) != 0;
    /// <summary>FNA bit 2: cryptographic erase is supported by Format NVM.</summary>
    public bool CryptoEraseFormatSupported => (Fna & 0x04) != 0;
    /// <summary>FNA bit 3 = 0: Format NVM accepts the broadcast NSID FFFFFFFFh (bit 3 SET means it does NOT).</summary>
    public bool FormatBroadcastNsidSupported => (Fna & 0x08) == 0;

    /// <summary>Plausibility check used by the Microsoft sample: VID and NN are non-zero.</summary>
    public bool IsPlausible => VendorId != 0 && NumberOfNamespaces != 0;

    /// <exception cref="ArgumentException">Fewer than 4096 bytes.</exception>
    public static NvmeIdentifyController Parse(ReadOnlySpan<byte> data4096)
    {
        if (data4096.Length < DataLength)
            throw new ArgumentException("Identify Controller data must be 4096 bytes.", nameof(data4096));
        return new NvmeIdentifyController
        {
            VendorId = BinaryPrimitives.ReadUInt16LittleEndian(data4096),
            SerialNumber = Ascii(data4096.Slice(4, 20)),
            ModelNumber = Ascii(data4096.Slice(24, 40)),
            FirmwareRevision = Ascii(data4096.Slice(64, 8)),
            Oacs = BinaryPrimitives.ReadUInt16LittleEndian(data4096.Slice(256, 2)),
            TotalNvmCapacity = BinaryPrimitives.ReadUInt128LittleEndian(data4096.Slice(280, 16)),
            UnallocatedNvmCapacity = BinaryPrimitives.ReadUInt128LittleEndian(data4096.Slice(296, 16)),
            Sanicap = BinaryPrimitives.ReadUInt32LittleEndian(data4096.Slice(328, 4)),
            NumberOfNamespaces = BinaryPrimitives.ReadUInt32LittleEndian(data4096.Slice(516, 4)),
            Fna = data4096[524],
        };
    }

    internal static string Ascii(ReadOnlySpan<byte> raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (byte b in raw) sb.Append(b is >= 0x20 and <= 0x7E ? (char)b : ' ');
        return sb.ToString().Trim();
    }
}
