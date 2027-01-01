using System.Buffers.Binary;
using System.Text;

namespace SecureErase.Core;

/// <summary>
/// Decoded ATA IDENTIFY DEVICE data (512 bytes; word n is the little-endian 16-bit value at byte offset 2n).
/// Bit positions follow ACS-3 table 45.
/// </summary>
public sealed record AtaIdentifyData
{
    /// <summary>Size of the IDENTIFY DEVICE data block.</summary>
    public const int DataLength = 512;

    /// <summary>Word 0 bit 15: the responder is an ATAPI device, not an ATA device.</summary>
    public bool IsAtapi { get; init; }

    /// <summary>Words 10-19, byte-swapped ATA string, trimmed.</summary>
    public string SerialNumber { get; init; } = "";
    /// <summary>Words 23-26.</summary>
    public string FirmwareRevision { get; init; } = "";
    /// <summary>Words 27-46.</summary>
    public string ModelNumber { get; init; } = "";

    /// <summary>Word 59 bit 12: Sanitize feature set supported.</summary>
    public bool SanitizeSupported { get; init; }
    /// <summary>Word 59 bit 13: CRYPTO SCRAMBLE EXT supported.</summary>
    public bool CryptoScrambleSupported { get; init; }
    /// <summary>Word 59 bit 14: OVERWRITE EXT supported.</summary>
    public bool OverwriteExtSupported { get; init; }
    /// <summary>Word 59 bit 15: BLOCK ERASE EXT supported.</summary>
    public bool BlockEraseSupported { get; init; }
    /// <summary>Word 59 bit 10: SANITIZE ANTIFREEZE LOCK EXT supported.</summary>
    public bool SanitizeAntifreezeLockSupported { get; init; }

    /// <summary>Word 82 bit 1: Security feature set supported (command-set word).</summary>
    public bool SecurityFeatureSetSupported { get; init; }
    /// <summary>Word 87 bit 14 = 1 and bit 15 = 0: words 85-87 are valid.</summary>
    public bool EnabledWordsValid { get; init; }
    /// <summary>Word 85 bit 1 (copy of word 128 bit 1); null when words 85-87 are not valid.</summary>
    public bool? SecurityEnabledWord85 { get; init; }

    /// <summary>Raw word 128 (security status).</summary>
    public ushort SecurityStatusWord { get; init; }
    /// <summary>Decoded word 128 plus the erase time estimates of words 89 / 90.</summary>
    public AtaSecurityState Security { get; init; } = new();
    /// <summary>Word 128 bit 8: Master Password Capability is Maximum (false = High).</summary>
    public bool MasterPasswordCapabilityMaximum { get; init; }
    /// <summary>Word 92: Master Password Identifier.</summary>
    public ushort MasterPasswordIdentifier { get; init; }
    /// <summary>The word 89 value is the saturated maximum: the real time is LONGER than the decoded one.</summary>
    public bool NormalEraseTimeIsLowerBound { get; init; }
    /// <summary>The word 90 value is the saturated maximum.</summary>
    public bool EnhancedEraseTimeIsLowerBound { get; init; }

    /// <summary>Word 169 bit 0: DATA SET MANAGEMENT / TRIM supported.</summary>
    public bool TrimSupported { get; init; }
    /// <summary>Word 69 bit 4: the device encrypts all user data.</summary>
    public bool EncryptsAllUserData { get; init; }
    /// <summary>Word 217: nominal media rotation rate (0 = not reported, 1 = non-rotating, 0401h-FFFEh = rpm).</summary>
    public ushort NominalRotationRate { get; init; }

    /// <summary>True = non-rotating (word 217 == 1), false = rotating (0401h..FFFEh), null = not reported / reserved.</summary>
    public bool? IsSsd => NominalRotationRate switch
    {
        0x0001 => true,
        >= 0x0401 and <= 0xFFFE => false,
        _ => null,
    };

    /// <summary>User addressable sectors: words 100-103 when 48-bit addressing is supported (word 83 bit 10),
    /// otherwise words 60-61.</summary>
    public ulong UserAddressableSectors { get; init; }

    /// <summary>Parses a 512-byte IDENTIFY DEVICE block.</summary>
    /// <exception cref="ArgumentException">Fewer than 512 bytes.</exception>
    public static AtaIdentifyData Parse(ReadOnlySpan<byte> identify512)
    {
        if (identify512.Length < DataLength)
            throw new ArgumentException("IDENTIFY DEVICE data must be 512 bytes.", nameof(identify512));

        ushort w59 = Word(identify512, 59);
        ushort w82 = Word(identify512, 82);
        ushort w83 = Word(identify512, 83);
        ushort w85 = Word(identify512, 85);
        ushort w87 = Word(identify512, 87);
        ushort w128 = Word(identify512, 128);
        bool enabledValid = (w87 & 0xC000) == 0x4000;
        bool lba48 = (w83 & 0xC000) == 0x4000 && (w83 & (1 << 10)) != 0;

        TimeSpan? normal = DecodeEraseTime(Word(identify512, 89), out bool normalLower);
        TimeSpan? enhanced = DecodeEraseTime(Word(identify512, 90), out bool enhancedLower);

        return new AtaIdentifyData
        {
            IsAtapi = (Word(identify512, 0) & 0x8000) != 0,
            SerialNumber = AtaString(identify512.Slice(20, 20)),
            FirmwareRevision = AtaString(identify512.Slice(46, 8)),
            ModelNumber = AtaString(identify512.Slice(54, 40)),
            SanitizeSupported = Bit(w59, 12),
            CryptoScrambleSupported = Bit(w59, 13),
            OverwriteExtSupported = Bit(w59, 14),
            BlockEraseSupported = Bit(w59, 15),
            SanitizeAntifreezeLockSupported = Bit(w59, 10),
            SecurityFeatureSetSupported = Bit(w82, 1),
            EnabledWordsValid = enabledValid,
            SecurityEnabledWord85 = enabledValid ? Bit(w85, 1) : null,
            SecurityStatusWord = w128,
            Security = new AtaSecurityState
            {
                Supported = Bit(w128, 0),
                Enabled = Bit(w128, 1),
                Locked = Bit(w128, 2),
                Frozen = Bit(w128, 3),
                CountExpired = Bit(w128, 4),
                EnhancedEraseSupported = Bit(w128, 5),
                NormalEraseTime = normal,
                EnhancedEraseTime = enhanced,
            },
            MasterPasswordCapabilityMaximum = Bit(w128, 8),
            MasterPasswordIdentifier = Word(identify512, 92),
            NormalEraseTimeIsLowerBound = normalLower,
            EnhancedEraseTimeIsLowerBound = enhancedLower,
            TrimSupported = Bit(Word(identify512, 169), 0),
            EncryptsAllUserData = Bit(Word(identify512, 69), 4),
            NominalRotationRate = Word(identify512, 217),
            UserAddressableSectors = lba48
                ? BinaryPrimitives.ReadUInt64LittleEndian(identify512.Slice(200, 8))
                : BinaryPrimitives.ReadUInt32LittleEndian(identify512.Slice(120, 4)),
        };
    }

    /// <summary>
    /// Decodes word 89 / 90. 0 = not specified (null). Bit 15 set: bits 14:0 x 2 minutes (7FFFh = more than 65532
    /// minutes). Bit 15 clear: bits 7:0 x 2 minutes (FFh = more than 508 minutes).
    /// </summary>
    public static TimeSpan? DecodeEraseTime(ushort word, out bool isLowerBound)
    {
        isLowerBound = false;
        if (word == 0) return null;
        int units;
        if ((word & 0x8000) != 0)
        {
            units = word & 0x7FFF;
            isLowerBound = units == 0x7FFF;
        }
        else
        {
            units = word & 0xFF;
            isLowerBound = units == 0xFF;
        }
        return units == 0 ? null : TimeSpan.FromMinutes(units * 2);
    }

    private static ushort Word(ReadOnlySpan<byte> data, int index) =>
        BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(index * 2, 2));

    private static bool Bit(ushort word, int bit) => (word & (1 << bit)) != 0;

    /// <summary>ATA strings store each character pair swapped; non-printable bytes become spaces.</summary>
    private static string AtaString(ReadOnlySpan<byte> raw)
    {
        var sb = new StringBuilder(raw.Length);
        for (int i = 0; i + 1 < raw.Length; i += 2)
        {
            sb.Append(Printable(raw[i + 1]));
            sb.Append(Printable(raw[i]));
        }
        return sb.ToString().Trim();
    }

    private static char Printable(byte b) => b is >= 0x20 and <= 0x7E ? (char)b : ' ';
}
