namespace SecureErase.Core;

/// <summary>Reason reported in LBA 7:0 when a SANITIZE DEVICE command is aborted (ACS-3 table 244).</summary>
public enum AtaSanitizeErrorReason
{
    NotReported = 0,
    /// <summary>The previous sanitize operation was unsuccessful (device is in the failure state).</summary>
    SanitizeUnsuccessful = 1,
    UnsupportedFeature = 2,
    /// <summary>The device is in the Sanitize Frozen state.</summary>
    SanitizeFrozen = 3,
    FreezeLockFailedAntifreeze = 4,
    Other = 255,
}

/// <summary>
/// Decoded output of an ATA SANITIZE DEVICE (B4h) command, normally SANITIZE STATUS EXT.
/// The status bits live in the HIGH byte of COUNT, so they are only meaningful when <see cref="StatusBitsValid"/>.
/// </summary>
public sealed record AtaSanitizeStatus
{
    /// <summary>The command completed without error at ATA level (<see cref="AtaCommandResult.IsSuccess"/>).</summary>
    public bool CommandSucceeded { get; init; }
    /// <summary>The device aborted the command (registers valid, ERR set).</summary>
    public bool CommandAborted { get; init; }
    /// <summary>Abort reason; meaningful only when <see cref="CommandAborted"/>.</summary>
    public AtaSanitizeErrorReason ErrorReason { get; init; }

    /// <summary>True when the command succeeded AND the high-order COUNT byte was returned, so the four state bits
    /// below are trustworthy. When false they must not be used to decide anything.</summary>
    public bool StatusBitsValid { get; init; }
    /// <summary>COUNT bit 15: the last sanitize operation completed without error.</summary>
    public bool CompletedWithoutError { get; init; }
    /// <summary>COUNT bit 14: a sanitize operation is in progress.</summary>
    public bool InProgress { get; init; }
    /// <summary>COUNT bit 13: the device is in the Sanitize Frozen state.</summary>
    public bool Frozen { get; init; }
    /// <summary>COUNT bit 12: sanitize antifreeze is set.</summary>
    public bool Antifreeze { get; init; }

    /// <summary>LBA 15:0: progress numerator over 65536 (FFFFh when nothing is in progress).</summary>
    public ushort ProgressRaw { get; init; }

    /// <summary>Progress in percent while an operation is in progress; null otherwise.</summary>
    public double? ProgressPercent => StatusBitsValid && InProgress ? ProgressRaw * 100.0 / 65536.0 : null;

    /// <summary>Decodes a raw command result. Never throws.</summary>
    public static AtaSanitizeStatus FromResult(AtaCommandResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        bool aborted = result.Win32Error == 0 && result.RegistersValid && (result.Status & AtaCommandResult.StatusErr) != 0;
        if (aborted)
        {
            byte reason = (byte)(result.Lba & 0xFF);
            return new AtaSanitizeStatus
            {
                CommandAborted = true,
                ErrorReason = reason <= 4 ? (AtaSanitizeErrorReason)reason : AtaSanitizeErrorReason.Other,
            };
        }
        if (!result.IsSuccess) return new AtaSanitizeStatus();

        bool valid = result.HighOrderValid;
        return new AtaSanitizeStatus
        {
            CommandSucceeded = true,
            StatusBitsValid = valid,
            CompletedWithoutError = valid && (result.Count & 0x8000) != 0,
            InProgress = valid && (result.Count & 0x4000) != 0,
            Frozen = valid && (result.Count & 0x2000) != 0,
            Antifreeze = valid && (result.Count & 0x1000) != 0,
            ProgressRaw = (ushort)(result.Lba & 0xFFFF),
        };
    }
}
