using System.Buffers.Binary;

namespace SecureErase.Core;

/// <summary>SSTAT bits 2:0 of the NVMe Sanitize Status log.</summary>
public enum NvmeSanitizeState
{
    /// <summary>The NVM subsystem has never been sanitized.</summary>
    NeverSanitized = 0,
    /// <summary>The most recent sanitize completed successfully.</summary>
    Succeeded = 1,
    InProgress = 2,
    /// <summary>The most recent sanitize failed (sanitize failure mode).</summary>
    Failed = 3,
    /// <summary>Completed successfully with deallocation of all media (No-Deallocate was overridden).</summary>
    SucceededWithForcedDeallocation = 4,
    /// <summary>A reserved value (5..7): never treated as success.</summary>
    Reserved = 7,
}

/// <summary>Decoded NVMe Sanitize Status log page (LID 81h, 512 bytes). Bit positions follow the NVMe Base
/// Specification (SSTAT: 2:0 status, 7:3 completed overwrite passes, 8 global data erased).</summary>
public sealed record NvmeSanitizeStatusLog
{
    public const int DataLength = 512;
    public const byte LogId = 0x81;

    /// <summary>Bytes 0-1: progress numerator over 65536 (FFFFh when no sanitize is in progress).</summary>
    public ushort Sprog { get; init; }
    /// <summary>Bytes 2-3, raw.</summary>
    public ushort Sstat { get; init; }
    /// <summary>Bytes 4-7: CDW10 of the Sanitize command that started the most recent operation.</summary>
    public uint Scdw10 { get; init; }

    public TimeSpan? EstimatedOverwriteTime { get; init; }
    public TimeSpan? EstimatedBlockEraseTime { get; init; }
    public TimeSpan? EstimatedCryptoEraseTime { get; init; }

    /// <summary>Status of the most recent sanitize operation.</summary>
    public NvmeSanitizeState State => (Sstat & 0x7) switch
    {
        0 => NvmeSanitizeState.NeverSanitized,
        1 => NvmeSanitizeState.Succeeded,
        2 => NvmeSanitizeState.InProgress,
        3 => NvmeSanitizeState.Failed,
        4 => NvmeSanitizeState.SucceededWithForcedDeallocation,
        _ => NvmeSanitizeState.Reserved,
    };

    /// <summary>True only for the two "completed successfully" states.</summary>
    public bool IsSuccess => State is NvmeSanitizeState.Succeeded or NvmeSanitizeState.SucceededWithForcedDeallocation;
    public bool IsInProgress => State == NvmeSanitizeState.InProgress;
    public bool IsFailed => State == NvmeSanitizeState.Failed;

    /// <summary>SSTAT bits 7:3.</summary>
    public int CompletedOverwritePasses => (Sstat >> 3) & 0x1F;
    /// <summary>SSTAT bit 8: no user data has been written since the last successful sanitize.</summary>
    public bool GlobalDataErased => (Sstat & 0x100) != 0;
    /// <summary>SANACT (bits 2:0) of <see cref="Scdw10"/>: 2 block erase, 3 overwrite, 4 crypto erase.</summary>
    public int SanitizeAction => (int)(Scdw10 & 0x7);

    /// <summary>Progress in percent while in progress; null otherwise.</summary>
    public double? ProgressPercent => IsInProgress ? Sprog * 100.0 / 65536.0 : null;

    /// <exception cref="ArgumentException">Fewer than 512 bytes.</exception>
    public static NvmeSanitizeStatusLog Parse(ReadOnlySpan<byte> log512)
    {
        if (log512.Length < DataLength)
            throw new ArgumentException("Sanitize Status log must be 512 bytes.", nameof(log512));
        return new NvmeSanitizeStatusLog
        {
            Sprog = BinaryPrimitives.ReadUInt16LittleEndian(log512),
            Sstat = BinaryPrimitives.ReadUInt16LittleEndian(log512.Slice(2, 2)),
            Scdw10 = BinaryPrimitives.ReadUInt32LittleEndian(log512.Slice(4, 4)),
            EstimatedOverwriteTime = Estimate(log512.Slice(8, 4)),
            EstimatedBlockEraseTime = Estimate(log512.Slice(12, 4)),
            EstimatedCryptoEraseTime = Estimate(log512.Slice(16, 4)),
        };
    }

    private static TimeSpan? Estimate(ReadOnlySpan<byte> raw)
    {
        uint seconds = BinaryPrimitives.ReadUInt32LittleEndian(raw);
        return seconds == 0xFFFFFFFF ? null : TimeSpan.FromSeconds(seconds);
    }
}
