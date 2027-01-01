namespace SecureErase.Core;

/// <summary>
/// A request to erase one whole physical disk. Immutable; build it from the <see cref="DiskInfo"/> the user selected.
/// </summary>
public sealed record EraseRequest
{
    /// <summary>Physical drive number of the target.</summary>
    public required int DiskIndex { get; init; }

    /// <summary>Identity of the disk the user selected (<see cref="DiskInfo.Identity"/>). The service re-enumerates the
    /// disk immediately before acting and refuses with <see cref="SafetyViolation.IdentityMismatch"/> when it differs.</summary>
    public required DiskIdentity ExpectedIdentity { get; init; }

    /// <summary>Requested method; <see cref="EraseMethod.Auto"/> lets the planner choose.</summary>
    public EraseMethod Method { get; init; } = EraseMethod.Auto;

    /// <summary>Options for <see cref="EraseMethod.Overwrite"/> (also used when Auto falls back to overwrite).</summary>
    public OverwriteOptions Overwrite { get; init; } = OverwriteOptions.Default;

    /// <summary>The text the user typed to confirm. Must equal <see cref="ConfirmationPhrase.For(DiskInfo)"/> of the
    /// CURRENT disk (see <see cref="ConfirmationPhrase.Matches"/>); otherwise the request is refused.</summary>
    public string ConfirmationToken { get; init; } = "";

    /// <summary>Only with <see cref="EraseMethod.Auto"/>: when no firmware method succeeds, fall back to a software
    /// overwrite. Ignored for explicit methods (an explicit method is never silently replaced). Default true.</summary>
    public bool AllowOverwriteFallback { get; init; } = true;

    /// <summary>Read-back check after a FIRMWARE erase: <see cref="VerifyMode.Sample"/> reads sampled blocks before and
    /// after the erase and fails verification when any sample that held non-zero data is unchanged afterwards;
    /// <see cref="VerifyMode.Full"/> additionally requires the whole disk to be readable as zeros or to differ from the
    /// pre-erase samples. Read errors after crypto/block erase yield <see cref="VerificationOutcome.Inconclusive"/>.
    /// Overwrite verification is configured separately in <see cref="OverwriteOptions.Verify"/>.</summary>
    public VerifyMode FirmwareVerify { get; init; } = VerifyMode.Sample;

    /// <summary>When a volume cannot be locked (files in use), dismount it anyway. Never applies to protected disks
    /// (those are refused before any volume is touched). Default false: a failed lock aborts the erase.</summary>
    public bool ForceDismount { get; init; }

    /// <summary>Upper bound for a single blocking firmware command / for sanitize polling. Null = derive from the
    /// device's own estimate (with safety margin), or a built-in default.</summary>
    public TimeSpan? FirmwareTimeout { get; init; }

    /// <summary>Creates a request for <paramref name="disk"/> with default options.</summary>
    public static EraseRequest For(DiskInfo disk, EraseMethod method = EraseMethod.Auto, string confirmationToken = "") =>
        new()
        {
            DiskIndex = disk.Index,
            ExpectedIdentity = disk.Identity,
            Method = method,
            ConfirmationToken = confirmationToken,
        };
}

/// <summary>One step of an <see cref="ErasePlan"/>.</summary>
/// <param name="Method">Concrete method (never Auto).</param>
/// <param name="Capability">The capability the decision was based on.</param>
/// <param name="Rationale">Korean one-line explanation of why the step is in the plan at this position.</param>
public sealed record ErasePlanStep(EraseMethod Method, MethodCapability Capability, string Rationale);

/// <summary>
/// The ordered list of methods the service will try for a request. Steps are tried in order; the next step is only
/// tried when the previous one ended with <see cref="AttemptOutcome.NotAttempted"/> or failed WITHOUT leaving the
/// device in an unsafe state (see <see cref="MethodAttempt.BlocksFallback"/>). Producing a plan never touches the disk
/// beyond read-only probing.
/// </summary>
public sealed record ErasePlan
{
    public required DiskInfo Disk { get; init; }
    public required EraseMethod RequestedMethod { get; init; }

    /// <summary>Methods to try, in order. Empty when nothing can be done (see <see cref="Refusal"/> / <see cref="Warnings"/>).</summary>
    public required IReadOnlyList<ErasePlanStep> Steps { get; init; }

    /// <summary>Methods that were considered and skipped, with the reason (for display).</summary>
    public IReadOnlyList<MethodCapability> Skipped { get; init; } = [];

    /// <summary>Non-blocking Korean warnings (dynamic disk, other bootable partition, SSD overwrite is only "Clear", ...).</summary>
    public IReadOnlyList<string> Warnings { get; init; } = [];

    /// <summary>Safety verdict for the request. When not allowed, <see cref="Steps"/> is empty and ExecuteAsync would refuse.</summary>
    public required SafetyCheckResult Safety { get; init; }

    /// <summary>Estimated duration of the first step; null when unknown.</summary>
    public TimeSpan? EstimatedDuration { get; init; }

    /// <summary>True when the request would be executed (safety passed and at least one step exists).</summary>
    public bool IsExecutable => Safety.Allowed && Steps.Count > 0;
}
