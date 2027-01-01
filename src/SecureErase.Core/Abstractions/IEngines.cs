namespace SecureErase.Core;

/// <summary>
/// Executes the firmware erase methods of one <see cref="EraseMethodFamily"/> (NVMe, ATA, ReinitializeMedia) on top of
/// the thin device transports of an <see cref="IDiskSession"/>. Platform-neutral and unit-testable with fake transports.
/// </summary>
public interface IFirmwareEraser
{
    /// <summary>The family handled by this eraser.</summary>
    EraseMethodFamily Family { get; }

    /// <summary>
    /// Read-only probe. Returns exactly one <see cref="MethodCapability"/> for every method of <see cref="Family"/>.
    /// Must only send non-destructive commands (IDENTIFY, log pages, SANITIZE STATUS EXT) and must never throw for
    /// device/OS failures: a failed probe yields <see cref="MethodAvailability.Unknown"/> /
    /// <see cref="CapabilityBlockReason.ProbeFailed"/> with the raw status, and an entry in <paramref name="log"/>.
    /// Works on a query session or an exclusive session.
    /// </summary>
    IReadOnlyList<MethodCapability> Probe(IDiskSession session, IPlatformEnvironment environment, IEraseLog log);

    /// <summary>
    /// Executes one method of this family on an EXCLUSIVE session and returns what happened. Never throws for device/OS
    /// failures (they are returned as <see cref="AttemptOutcome.Failed"/> / <see cref="AttemptOutcome.NotAttempted"/>
    /// with raw status codes, and every command sent is logged with its codes).
    /// <para><b>Success</b> (<see cref="AttemptOutcome.Succeeded"/>) is returned only when the DEVICE confirmed
    /// completion: NVMe sanitize status log shows "succeeded" for the command this call issued; ATA SANITIZE STATUS EXT
    /// shows "completed without error" and not in progress; ATA SECURITY ERASE UNIT returned without ERR and a fresh
    /// IDENTIFY shows security disabled; Format NVM returned success status. For ReinitializeMedia, a TRUE IOCTL
    /// return is NOT sufficient by itself (see the implementing class).</para>
    /// <para><b>Cancellation</b>: <paramref name="cancellationToken"/> is honored only BEFORE the first state-changing
    /// command (returns <see cref="AttemptOutcome.Canceled"/> with DeviceStateChanged = false). Once a firmware erase
    /// has started it cannot be aborted; the method keeps waiting/polling until the device finishes or the timeout
    /// elapses, regardless of the token.</para>
    /// </summary>
    /// <param name="session">Exclusive session (volumes locked).</param>
    /// <param name="method">A method whose family equals <see cref="Family"/>.</param>
    /// <param name="timeout">Upper bound for the whole operation; null = derive from device estimates.</param>
    /// <param name="progress">Progress sink (stage <see cref="EraseStage.FirmwareErasing"/>); may be null.</param>
    /// <param name="log">Step log.</param>
    /// <exception cref="ArgumentException"><paramref name="method"/> is not of this family, or session not exclusive.</exception>
    Task<MethodAttempt> ExecuteAsync(
        IDiskSession session,
        EraseMethod method,
        TimeSpan? timeout,
        IProgress<EraseProgress>? progress,
        IEraseLog log,
        CancellationToken cancellationToken);
}

/// <summary>Whole-drive software overwrite with verification and TRIM, on top of <see cref="IRawDisk"/>.</summary>
public interface IOverwriteEngine
{
    /// <summary>
    /// Validates <paramref name="options"/> against <paramref name="disk"/> without doing I/O. Returns
    /// <see cref="SafetyCheckResult.Ok"/> or a refusal with <see cref="SafetyViolation.InvalidOptions"/>.
    /// </summary>
    SafetyCheckResult ValidateOptions(OverwriteOptions options, long diskLength, int logicalSectorSize, int physicalSectorSize);

    /// <summary>
    /// Runs all passes over [0, Length), then verification, then (optionally) head/tail zeroing and TRIM. Blocking;
    /// the caller runs it on a worker thread. Never throws for I/O failures.
    /// <para><b>Success</b> requires: every byte of the FINAL pass written (no entry in
    /// <see cref="MethodAttempt.UnwrittenRanges"/>), every pass flushed successfully, and verification (when requested)
    /// <see cref="VerificationOutcome.Passed"/>. A rejected TRIM does not affect success.</para>
    /// <para>Write errors: a failed chunk is retried <see cref="OverwriteOptions.MaxRetriesPerChunk"/> times, then
    /// subdivided down to single logical sectors; unwritable ranges are recorded and the pass continues, ending in
    /// <see cref="AttemptOutcome.Failed"/>. Device-gone errors (21, 55, 1167) and ERROR_ACCESS_DENIED (5) abort at once.
    /// An error storm is bounded: after 8 consecutive chunks without a single accepted byte, failing chunks are no
    /// longer subdivided, and after 64 such chunks the overwrite is aborted. A pass with unwritten ranges is not
    /// counted in <see cref="MethodAttempt.PassesCompleted"/>. Verification read errors are retried and narrowed down
    /// to the unreadable sectors the same way; any sector that stays unreadable fails verification.</para>
    /// <para>Cancellation is checked between chunks and returns <see cref="AttemptOutcome.Canceled"/> with
    /// DeviceStateChanged = true when anything was written.</para>
    /// </summary>
    MethodAttempt Execute(
        IRawDisk disk,
        OverwriteOptions options,
        IProgress<EraseProgress>? progress,
        IEraseLog log,
        CancellationToken cancellationToken);
}

/// <summary>Decides which methods to try and in which order. Pure function of its inputs (no I/O).</summary>
public interface IEraseMethodPlanner
{
    /// <summary>
    /// Builds the plan for <paramref name="request"/>.
    /// Explicit method: exactly one step when the capability is selectable; otherwise no step and the capability is
    /// listed in <see cref="ErasePlan.Skipped"/>.
    /// <see cref="EraseMethod.Auto"/>: every selectable firmware method (Available or AvailableUnconfirmed) in exactly
    /// the order of <see cref="EraseMethods.AutoPreferenceOrder"/>, followed by <see cref="EraseMethod.Overwrite"/> when
    /// <see cref="EraseRequest.AllowOverwriteFallback"/> is true and Overwrite is selectable. Consequently a rotating
    /// disk without firmware methods gets Overwrite as its only step.
    /// </summary>
    /// <param name="safety">The safety verdict already computed for the request; copied into the plan. When it is a
    /// refusal the plan has no steps.</param>
    ErasePlan CreatePlan(DiskInfo disk, EraseCapabilities capabilities, EraseRequest request, SafetyCheckResult safety, IPlatformEnvironment environment);
}

/// <summary>
/// Decides whether a request may run. Pure function of its inputs (no I/O).
/// Checks, in this order (first violation wins): process elevated; disk found; identity matches
/// <see cref="EraseRequest.ExpectedIdentity"/>; disk NOT protected (<see cref="DiskInfo.IsProtected"/> — no option,
/// flag or token can override this); disk not read-only; size/sector sizes valid; options valid; confirmation token
/// matches <see cref="ConfirmationPhrase"/>.
/// </summary>
public interface ISafetyPolicy
{
    /// <summary>Full validation for execution.</summary>
    /// <param name="request">The request.</param>
    /// <param name="currentDisk">Fresh snapshot of the disk at <see cref="EraseRequest.DiskIndex"/>, or null when absent.</param>
    SafetyCheckResult Validate(EraseRequest request, DiskInfo? currentDisk, IPlatformEnvironment environment);

    /// <summary>Same as <see cref="Validate"/> but skips ONLY the confirmation-token check (used by PlanAsync so a UI can
    /// show the plan before the user types the phrase). Protected disks are still refused.</summary>
    SafetyCheckResult ValidateForPlanning(EraseRequest request, DiskInfo? currentDisk, IPlatformEnvironment environment);

    /// <summary>Calls <see cref="Validate"/> and throws when refused.</summary>
    /// <exception cref="SafetyViolationException">The request is refused.</exception>
    void EnsureAllowed(EraseRequest request, DiskInfo? currentDisk, IPlatformEnvironment environment);

    /// <summary>Non-blocking Korean warnings for a disk (dynamic disk, volumes spanning other disks, other bootable
    /// partition, virtual/iSCSI/fibre bus, SSD + overwrite is only "Clear", removable, offline).</summary>
    IReadOnlyList<string> GetWarnings(DiskInfo disk, EraseMethod method);
}

/// <summary>Report format.</summary>
public enum ReportFormat
{
    /// <summary>Korean plain text for humans.</summary>
    Text = 0,
    /// <summary>JSON (UTF-8, camelCase, enums as strings) for machines.</summary>
    Json,
}

/// <summary>Renders an <see cref="EraseResult"/> as an erase report / certificate.</summary>
public interface IEraseReportWriter
{
    /// <summary>Renders the report to a string.</summary>
    string Format(EraseResult result, ReportFormat format);

    /// <summary>Writes the report to <paramref name="path"/> (UTF-8, overwrite). The path must NOT be on the erased disk;
    /// that is the caller's responsibility.</summary>
    void Write(EraseResult result, ReportFormat format, string path);
}
