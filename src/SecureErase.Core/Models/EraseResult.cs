namespace SecureErase.Core;

/// <summary>
/// Raw status codes captured from the OS and the device for one command. Every member is null when not applicable /
/// not available. Values are reported verbatim (never "cleaned up") so they can be shown and logged.
/// </summary>
public sealed record DeviceStatus
{
    /// <summary>Win32 error code (GetLastError) of the failed call; 0 when the call returned TRUE.</summary>
    public int? Win32Error { get; init; }
    /// <summary>STORAGE_PROTOCOL_COMMAND.ReturnStatus (1 = STORAGE_PROTOCOL_STATUS_SUCCESS).</summary>
    public uint? StorageProtocolStatus { get; init; }
    /// <summary>Raw STORAGE_PROTOCOL_COMMAND.ErrorCode (NVMe completion status field as delivered by Windows).</summary>
    public uint? NvmeStatus { get; init; }
    /// <summary>ATA Status register.</summary>
    public byte? AtaStatus { get; init; }
    /// <summary>ATA Error register.</summary>
    public byte? AtaError { get; init; }
    /// <summary>SCSI status byte.</summary>
    public byte? ScsiStatus { get; init; }
    /// <summary>SCSI sense key.</summary>
    public byte? SenseKey { get; init; }
    /// <summary>SCSI additional sense code.</summary>
    public byte? Asc { get; init; }
    /// <summary>SCSI additional sense code qualifier.</summary>
    public byte? Ascq { get; init; }

    /// <summary>Creates a status carrying only a Win32 error code.</summary>
    public static DeviceStatus FromWin32(int error) => new() { Win32Error = error };

    /// <summary>Compact text such as <c>Win32=5 ATA status=0x51 error=0x04</c> (empty when nothing is set).</summary>
    public override string ToString()
    {
        var parts = new List<string>();
        if (Win32Error is { } w) parts.Add($"Win32={w}");
        if (StorageProtocolStatus is { } sp) parts.Add($"ProtocolStatus=0x{sp:X}");
        if (NvmeStatus is { } n) parts.Add($"NVMe=0x{n:X}");
        if (AtaStatus is { } s) parts.Add($"ATA status=0x{s:X2}");
        if (AtaError is { } e) parts.Add($"error=0x{e:X2}");
        if (ScsiStatus is { } ss) parts.Add($"SCSI status=0x{ss:X2}");
        if (SenseKey is { } sk) parts.Add($"sense={sk:X}/{Asc ?? 0:X2}/{Ascq ?? 0:X2}");
        return string.Join(" ", parts);
    }
}

public enum EraseLogLevel
{
    Info = 0,
    Warning,
    Error,
}

/// <summary>One step of the operation log (also written to the report).</summary>
public sealed record EraseLogEntry
{
    /// <summary>UTC time the entry was created.</summary>
    public required DateTimeOffset Timestamp { get; init; }
    public EraseLogLevel Level { get; init; } = EraseLogLevel.Info;
    /// <summary>Stable, dotted, English step identifier, e.g. <c>volume.lock</c>, <c>nvme.sanitize.start</c>,
    /// <c>ata.security.set-password</c>, <c>overwrite.pass</c>. Not shown to end users; used in reports and tests.</summary>
    public required string Step { get; init; }
    /// <summary>Korean human-readable message.</summary>
    public required string Message { get; init; }
    /// <summary>Method the entry belongs to; null for preparation / finalization.</summary>
    public EraseMethod? Method { get; init; }
    /// <summary>Raw OS/device status codes, when the entry records a command result.</summary>
    public DeviceStatus? Status { get; init; }
}

/// <summary>Outcome of read-back verification.</summary>
public enum VerificationOutcome
{
    /// <summary>Verification was not requested (<see cref="VerifyMode.None"/>) or never reached.</summary>
    NotRequested = 0,
    /// <summary>Every verified byte matched the expectation.</summary>
    Passed,
    /// <summary>At least one mismatch, or at least one unreadable block after an overwrite. Forces overall failure.</summary>
    Failed,
    /// <summary>Verification could not decide (e.g. blocks unreadable after a firmware crypto erase, which the ATA/NVMe
    /// specifications permit). Does not by itself fail a firmware erase the device confirmed, but is reported.</summary>
    Inconclusive,
}

/// <summary>Outcome of the best-effort whole-disk TRIM.</summary>
public enum TrimOutcome
{
    /// <summary>TRIM was not requested.</summary>
    NotRequested = 0,
    /// <summary>All ranges were accepted by the OS.</summary>
    Succeeded,
    /// <summary>The device/OS rejected TRIM (normal for HDDs and many USB bridges). Not an erase failure.</summary>
    NotSupported,
    /// <summary>TRIM failed for another reason (see log). Not an erase failure.</summary>
    Failed,
    /// <summary>Not executed because the preceding overwrite did not complete.</summary>
    Skipped,
}

/// <summary>A byte range that could not be written (or failed verification).</summary>
/// <param name="Offset">Byte offset from the start of the disk (multiple of the logical sector size).</param>
/// <param name="Length">Length in bytes (multiple of the logical sector size).</param>
/// <param name="Win32Error">Win32 error of the last failed write/read; 0 for a verification mismatch.</param>
public sealed record UnwrittenRange(long Offset, long Length, int Win32Error);

/// <summary>Outcome of one method attempt.</summary>
public enum AttemptOutcome
{
    /// <summary>The method verifiably completed: the device confirmed completion (sanitize status "completed without
    /// error", security disabled again after SECURITY ERASE UNIT, ...) or every byte was written and flushed without
    /// error; and any verification that ran did not fail.</summary>
    Succeeded = 0,
    /// <summary>The method ran (at least one state-changing command was sent) and did not verifiably complete.</summary>
    Failed,
    /// <summary>The method was refused (by the OS, the device or a precondition) BEFORE any state-changing command was
    /// accepted. The device content and state are unchanged; a fallback method may be tried.</summary>
    NotAttempted,
    /// <summary>Canceled by the user. <see cref="MethodAttempt.DeviceStateChanged"/> tells whether data was already modified.</summary>
    Canceled,
}

/// <summary>What happened when one concrete method was tried. Produced by <see cref="IFirmwareEraser"/> and
/// <see cref="IOverwriteEngine"/>; collected in <see cref="EraseResult.Attempts"/>.</summary>
public sealed record MethodAttempt
{
    public required EraseMethod Method { get; init; }
    public required AttemptOutcome Outcome { get; init; }

    /// <summary>True when any state-changing command was accepted by the device (data may be partially destroyed,
    /// a password may have been set, a sanitize may be running).</summary>
    public bool DeviceStateChanged { get; init; }

    /// <summary>True when NO further method may be tried automatically after this attempt, because the device is in a
    /// state that needs attention first (sanitize still in progress or in failure mode, ATA password left set, device
    /// disappeared). Always false for <see cref="AttemptOutcome.Succeeded"/> and <see cref="AttemptOutcome.NotAttempted"/>.</summary>
    public bool BlocksFallback { get; init; }

    /// <summary>Korean explanation when the outcome is not Succeeded; empty otherwise.</summary>
    public string FailureMessage { get; init; } = "";

    /// <summary>Raw status of the decisive command (the refusal / the failure); null when not applicable.</summary>
    public DeviceStatus? Status { get; init; }

    /// <summary>Korean messages the user MUST see (e.g. "the drive still has an ATA password set: ..."). Usually empty.</summary>
    public IReadOnlyList<string> CriticalWarnings { get; init; } = [];

    public DateTimeOffset StartedAt { get; init; }
    public DateTimeOffset FinishedAt { get; init; }

    // ---- overwrite-specific (defaults for firmware methods) ----

    /// <summary>Sum over all passes of bytes successfully written.</summary>
    public long BytesWritten { get; init; }
    /// <summary>Number of passes that ran to the end of the disk.</summary>
    public int PassesCompleted { get; init; }
    /// <summary>Ranges that could not be written in the final pass, or that mismatched in verification. Non-empty forces
    /// <see cref="AttemptOutcome.Failed"/>.</summary>
    public IReadOnlyList<UnwrittenRange> UnwrittenRanges { get; init; } = [];
    public VerificationOutcome Verification { get; init; } = VerificationOutcome.NotRequested;
    public TrimOutcome Trim { get; init; } = TrimOutcome.NotRequested;
}

/// <summary>Overall outcome of <see cref="ISecureEraseService.ExecuteAsync"/>.</summary>
public enum EraseOutcome
{
    /// <summary>One method verifiably succeeded (see <see cref="AttemptOutcome.Succeeded"/>) and post-erase
    /// verification did not fail.</summary>
    Succeeded = 0,
    /// <summary>No method succeeded. The disk content may be partially destroyed (see <see cref="EraseResult.DeviceStateChanged"/>).</summary>
    Failed,
    /// <summary>Canceled by the user.</summary>
    Canceled,
    /// <summary>Refused by the safety policy before anything was touched (see <see cref="EraseResult.Refusal"/>).</summary>
    Refused,
}

/// <summary>
/// Final report of an erase operation. <see cref="Success"/> is true ONLY when the erase verifiably succeeded;
/// every other situation (including "probably worked but could not be confirmed") is not success.
/// </summary>
public sealed record EraseResult
{
    public required EraseOutcome Outcome { get; init; }

    /// <summary>Shorthand for <c>Outcome == EraseOutcome.Succeeded</c>.</summary>
    public bool Success => Outcome == EraseOutcome.Succeeded;

    /// <summary>Snapshot of the disk taken right before the operation; null when the disk was not found.</summary>
    public DiskInfo? Disk { get; init; }

    /// <summary>The method the caller asked for (may be Auto).</summary>
    public required EraseMethod RequestedMethod { get; init; }

    /// <summary>The concrete method that succeeded; null unless <see cref="Success"/>.</summary>
    public EraseMethod? MethodUsed { get; init; }

    /// <summary>Every method tried, in order, including refused ones ("fallbacks attempted"). The last entry is the
    /// decisive one.</summary>
    public IReadOnlyList<MethodAttempt> Attempts { get; init; } = [];

    /// <summary>Chronological step log with raw Win32 / NVMe / ATA status codes.</summary>
    public IReadOnlyList<EraseLogEntry> Log { get; init; } = [];

    /// <summary>UTC start time.</summary>
    public required DateTimeOffset StartedAt { get; init; }
    /// <summary>UTC end time.</summary>
    public required DateTimeOffset FinishedAt { get; init; }
    public TimeSpan Duration => FinishedAt - StartedAt;

    /// <summary>Verification outcome of the decisive attempt (overwrite verify or post-firmware read-back).</summary>
    public VerificationOutcome Verification { get; init; } = VerificationOutcome.NotRequested;

    /// <summary>TRIM outcome (overwrite only).</summary>
    public TrimOutcome Trim { get; init; } = TrimOutcome.NotRequested;

    /// <summary>NIST category achieved: the method's level when <see cref="Success"/>, otherwise
    /// <see cref="SanitizationLevel.Unknown"/>.</summary>
    public SanitizationLevel SanitizationLevel { get; init; } = SanitizationLevel.Unknown;

    /// <summary>True when any attempt changed device state or data (even if the overall outcome is not success).</summary>
    public bool DeviceStateChanged { get; init; }

    /// <summary>Korean one-paragraph summary for the user (success text, or why it failed / was refused).</summary>
    public string Message { get; init; } = "";

    /// <summary>Set when <see cref="Outcome"/> is <see cref="EraseOutcome.Refused"/>.</summary>
    public SafetyCheckResult? Refusal { get; init; }

    /// <summary>Korean messages the user MUST see (union of the attempts' critical warnings plus service-level ones).</summary>
    public IReadOnlyList<string> CriticalWarnings { get; init; } = [];

    /// <summary>Process exit code (same contract as the CLI): 0 success, 1 failed, 3 refused, 4 canceled.
    /// 2 is reserved for command-line usage errors and 5 for "not administrator / unsupported platform".</summary>
    public int ExitCode => Outcome switch
    {
        EraseOutcome.Succeeded => 0,
        EraseOutcome.Failed => 1,
        EraseOutcome.Refused => 3,
        EraseOutcome.Canceled => 4,
        _ => 1,
    };
}
