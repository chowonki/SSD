namespace SecureErase.Core;

/// <summary>
/// Orchestrates an erase: validate → probe → plan → lock → try the plan steps in order → verify → finalize → report.
/// All platform access goes through <see cref="PlatformServices"/>, so the whole flow is testable with fakes.
/// </summary>
public sealed class SecureEraseService : ISecureEraseService
{
    private readonly PlatformServices _platform;
    private readonly ISafetyPolicy _safety;
    private readonly IEraseMethodPlanner _planner;
    private readonly IReadOnlyList<IFirmwareEraser> _erasers;
    private readonly IOverwriteEngine _overwrite;
    private readonly TimeProvider _time;
    private int _running;

    public SecureEraseService(PlatformServices platform)
        : this(platform, new SafetyPolicy(), new EraseMethodPlanner(),
            [new NvmeFirmwareEraser(), new AtaFirmwareEraser(), new ReinitializeMediaEraser()], new OverwriteEngine())
    {
    }

    public SecureEraseService(PlatformServices platform, ISafetyPolicy safety, IEraseMethodPlanner planner,
        IReadOnlyList<IFirmwareEraser> firmwareErasers, IOverwriteEngine overwriteEngine, TimeProvider? timeProvider = null)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _safety = safety ?? throw new ArgumentNullException(nameof(safety));
        _planner = planner ?? throw new ArgumentNullException(nameof(planner));
        _erasers = firmwareErasers ?? throw new ArgumentNullException(nameof(firmwareErasers));
        _overwrite = overwriteEngine ?? throw new ArgumentNullException(nameof(overwriteEngine));
        _time = timeProvider ?? TimeProvider.System;
    }

    public IPlatformEnvironment Environment => _platform.Environment;

    public IReadOnlyList<DiskInfo> GetDisks() => _platform.Enumerator.GetDisks();

    public string GetConfirmationPhrase(DiskInfo disk) => ConfirmationPhrase.For(disk);

    // =================================================================================================================
    // Capabilities
    // =================================================================================================================

    public EraseCapabilities GetCapabilities(DiskInfo disk)
    {
        ArgumentNullException.ThrowIfNull(disk);
        var log = new EraseLog(_time);
        AtaSecurityState? ataSecurity = null;
        var found = new Dictionary<EraseMethod, MethodCapability>();

        if (disk.IsProtected)
        {
            // Never touch a protected device, not even to probe it.
            foreach (var method in EraseMethods.AllConcrete)
                found[method] = FirmwareSupport.Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.None, disk.ProtectedReason);
            return Build(disk, found, null, log);
        }

        IDiskSession? session = null;
        try
        {
            session = _platform.Sessions.OpenForQuery(disk);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            var status = ex is Win32IoException win32 ? DeviceStatus.FromWin32(win32.Win32ErrorCode) : null;
            log.Error("probe.open", Strings.ProbeOpenFailed(ex.Message), null, status);
            foreach (var method in EraseMethods.AllConcrete.Where(m => m.IsFirmware()))
                found[method] = FirmwareSupport.Capability(method, MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed, probeStatus: status);
        }

        if (session is not null)
        {
            try
            {
                foreach (var eraser in _erasers)
                {
                    try
                    {
                        var capabilities = eraser is AtaFirmwareEraser ata
                            ? ata.Probe(session, Environment, log, out ataSecurity)
                            : eraser.Probe(session, Environment, log);
                        foreach (var capability in capabilities)
                            if (capability.Method.GetFamily() == eraser.Family) found[capability.Method] = capability;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        // Erasers must not throw from Probe; if one does, its methods are simply unknown.
                        log.Error("probe.error", Strings.UnexpectedError(ex.Message));
                    }
                }
            }
            finally
            {
                try { session.Dispose(); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { log.Warn("probe.close", Strings.UnexpectedError(ex.Message)); }
            }
        }

        // Software overwrite needs nothing from the device except being writable.
        found[EraseMethod.Overwrite] = disk.IsReadOnly
            ? FirmwareSupport.Capability(EraseMethod.Overwrite, MethodAvailability.Blocked, CapabilityBlockReason.ReadOnly)
            : FirmwareSupport.Capability(EraseMethod.Overwrite, MethodAvailability.Available);

        if (disk.IsReadOnly)
        {
            foreach (var method in EraseMethods.AllConcrete.Where(m => m.IsFirmware()))
                if (found.TryGetValue(method, out var c) && c.IsSelectable)
                    found[method] = FirmwareSupport.Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.ReadOnly);
        }
        return Build(disk, found, ataSecurity, log);
    }

    private static EraseCapabilities Build(DiskInfo disk, Dictionary<EraseMethod, MethodCapability> found, AtaSecurityState? ataSecurity, EraseLog log) =>
        new()
        {
            Disk = disk.Identity,
            DiskIndex = disk.Index,
            Methods = EraseMethods.AllConcrete
                .Select(m => found.TryGetValue(m, out var c)
                    ? c
                    : FirmwareSupport.Capability(m, MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed))
                .ToArray(),
            AtaSecurity = ataSecurity,
            ProbeLog = log.Entries,
        };

    // =================================================================================================================
    // Plan
    // =================================================================================================================

    public Task<ErasePlan> PlanAsync(EraseRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            var disk = _platform.Enumerator.GetDisk(request.DiskIndex);
            var safety = _safety.ValidateForPlanning(request, disk, Environment);
            if (disk is null || !safety.Allowed)
            {
                return new ErasePlan
                {
                    Disk = disk ?? Placeholder(request),
                    RequestedMethod = request.Method,
                    Steps = [],
                    Safety = safety,
                };
            }
            cancellationToken.ThrowIfCancellationRequested();
            var capabilities = GetCapabilities(disk);
            cancellationToken.ThrowIfCancellationRequested();
            return CreatePlan(disk, capabilities, request, safety);
        }, cancellationToken);
    }

    private ErasePlan CreatePlan(DiskInfo disk, EraseCapabilities capabilities, EraseRequest request, SafetyCheckResult safety)
    {
        var plan = _planner.CreatePlan(disk, capabilities, request, safety, Environment);
        var first = plan.Steps.Count > 0 ? plan.Steps[0].Method : request.Method;
        var warnings = _safety.GetWarnings(disk, first).Concat(plan.Warnings).Distinct().ToArray();
        return plan with { Warnings = warnings };
    }

    private static DiskInfo Placeholder(EraseRequest request) => new()
    {
        Index = request.DiskIndex,
        DevicePath = "",
        SizeBytes = request.ExpectedIdentity?.SizeBytes ?? 0,
        Model = request.ExpectedIdentity?.Model ?? "",
        SerialNumber = request.ExpectedIdentity?.SerialNumber ?? "",
        BusType = request.ExpectedIdentity?.BusType ?? BusType.Unknown,
    };

    // =================================================================================================================
    // Execute
    // =================================================================================================================

    public Task<EraseResult> ExecuteAsync(EraseRequest request, IProgress<EraseProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (Interlocked.CompareExchange(ref _running, 1, 0) != 0)
            throw new InvalidOperationException("An erase operation is already running on this service instance.");

        return Task.Run(async () =>
        {
            try
            {
                return await new Operation(this, request, progress, cancellationToken).RunAsync().ConfigureAwait(false);
            }
            finally
            {
                Volatile.Write(ref _running, 0);
            }
        });
    }

    /// <summary>Forwards component progress with the operation-wide elapsed time; terminal stages are reserved for the
    /// service, so that exactly one terminal report is sent, last.</summary>
    private sealed class ProgressRelay(IProgress<EraseProgress>? sink, TimeProvider time, long start) : IProgress<EraseProgress>
    {
        public void Report(EraseProgress value)
        {
            if (sink is null || value.IsTerminal) return;
            Send(value with { Elapsed = time.GetElapsedTime(start) });
        }

        public void Stage(EraseStage stage, EraseMethod? method, string? message = null) =>
            Send(new EraseProgress
            {
                Stage = stage,
                Method = method,
                Elapsed = time.GetElapsedTime(start),
                Message = message ?? Strings.StageName(stage),
            });

        /// <summary>A broken progress sink (closed console, failing redirect target, throwing custom IProgress) must
        /// never change what the erase does or reports: its exceptions - including OperationCanceledException, which
        /// is not a cancellation request - are swallowed here, for every engine that reports through this relay.</summary>
        private void Send(EraseProgress value)
        {
            if (sink is null) return;
            try
            {
                sink.Report(value);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
            }
        }
    }

    private sealed class Operation(SecureEraseService service, EraseRequest request, IProgress<EraseProgress>? progress, CancellationToken ct)
    {
        private readonly TimeProvider _time = service._time;
        private readonly EraseLog _log = new(service._time);
        private readonly List<MethodAttempt> _attempts = [];
        private readonly List<string> _criticalWarnings = [];
        private readonly DateTimeOffset _startedAt = service._time.GetUtcNow();
        private readonly ProgressRelay _relay = new(progress, service._time, service._time.GetTimestamp());
        private DiskInfo? _disk;

        public async Task<EraseResult> RunAsync()
        {
            EraseResult result;
            try
            {
                result = await RunCoreAsync().ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                result = Finish(EraseOutcome.Canceled, Strings.ResultCanceled(AnyStateChanged));
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _log.Error("service.error", Strings.UnexpectedError(ex.Message));
                result = Finish(EraseOutcome.Failed, Strings.UnexpectedError(ex.Message));
            }

            // Exactly one terminal report, last.
            var stage = result.Outcome switch
            {
                EraseOutcome.Succeeded => EraseStage.Completed,
                EraseOutcome.Canceled => EraseStage.Canceled,
                _ => EraseStage.Failed,
            };
            try
            {
                progress?.Report(new EraseProgress
                {
                    Stage = stage,
                    Method = result.MethodUsed,
                    Percent = result.Success ? 100 : null,
                    OverallPercent = result.Success ? 100 : null,
                    Elapsed = result.Duration,
                    Message = result.Message,
                });
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // A broken progress sink must not change the result of the erase.
            }
            return result;
        }

        private bool AnyStateChanged => _attempts.Any(a => a.DeviceStateChanged);

        private async Task<EraseResult> RunCoreAsync()
        {
            var environment = service.Environment;

            // ---- 1. validate (fresh snapshot, full safety check including the typed confirmation) ----
            _relay.Stage(EraseStage.Validating, null);
            try
            {
                _disk = service._platform.Enumerator.GetDisk(request.DiskIndex);
            }
            catch (Win32IoException ex)
            {
                _log.Error("validate.enumerate", ex.Message, null, DeviceStatus.FromWin32(ex.Win32ErrorCode));
                return Finish(EraseOutcome.Failed, ex.Message);
            }
            var safety = service._safety.Validate(request, _disk, environment);
            if (!safety.Allowed)
            {
                _log.Error("validate.refused", safety.Message);
                return Finish(EraseOutcome.Refused, safety.Message, safety);
            }
            var disk = _disk!;
            _log.Info("validate.ok", Strings.LogValidated(disk.DisplayName));
            ct.ThrowIfCancellationRequested();

            // ---- 2. probe + plan (read-only) ----
            _relay.Stage(EraseStage.Probing, null);
            var capabilities = service.GetCapabilities(disk);
            foreach (var entry in capabilities.ProbeLog) _log.Add(entry);
            var plan = service.CreatePlan(disk, capabilities, request, safety);
            foreach (var skipped in plan.Skipped)
                _log.Info("plan.skipped", Strings.LogPlanSkipped(skipped.Method.GetDisplayName(), Strings.AvailabilityName(skipped.Availability), skipped.BlockReasonText),
                    skipped.Method, skipped.ProbeStatus);
            if (plan.Steps.Count == 0)
            {
                string reasons = string.Join(" ", plan.Skipped
                    .Where(s => request.Method == EraseMethod.Auto || s.Method == request.Method)
                    .Select(s => $"[{s.Method.GetDisplayName()}] {Strings.AvailabilityName(s.Availability)}: {s.BlockReasonText}"));
                return Finish(EraseOutcome.Failed, Strings.ResultNoUsableMethod(reasons));
            }
            _log.Info("plan", Strings.LogPlan(string.Join(" → ", plan.Steps.Select(s => s.Method.GetDisplayName()))));
            ct.ThrowIfCancellationRequested();

            // ---- 3. lock + dismount + open. Re-validate identity one more time right before. ----
            _relay.Stage(EraseStage.PreparingDisk, null);
            DiskInfo? recheck;
            try
            {
                recheck = service._platform.Enumerator.GetDisk(request.DiskIndex);
            }
            catch (Win32IoException ex)
            {
                _log.Error("validate.enumerate", ex.Message, null, DeviceStatus.FromWin32(ex.Win32ErrorCode));
                return Finish(EraseOutcome.Failed, ex.Message);
            }
            var recheckSafety = service._safety.Validate(request, recheck, environment);
            if (!recheckSafety.Allowed)
            {
                _log.Error("validate.refused", recheckSafety.Message);
                return Finish(EraseOutcome.Refused, recheckSafety.Message, recheckSafety);
            }
            disk = _disk = recheck!;

            IDiskSession session;
            try
            {
                session = service._platform.Sessions.OpenExclusive(disk, new DiskSessionOptions { ForceDismount = request.ForceDismount }, _log);
            }
            catch (SafetyViolationException ex)
            {
                // The native layer re-validates identity/protection on the handle it is about to write to and refuses
                // before anything is modified: report it as a refusal, not as a crash.
                _log.Error("validate.refused", ex.Message);
                return Finish(EraseOutcome.Refused, ex.Message, ex.Result);
            }
            catch (Win32IoException ex)
            {
                _log.Error(ex is VolumeLockException ? "volume.lock" : "disk.open", ex.Message, null, DeviceStatus.FromWin32(ex.Win32ErrorCode));
                return Finish(EraseOutcome.Failed, Strings.ResultPrepareFailed(ex.Message));
            }

            bool success = false;
            bool canceled = false;
            string? openProblem = null;
            try
            {
                if (!session.IsExclusive)
                    openProblem = Strings.ResultSessionNotExclusive;
                else if (session.RawDisk.Length != disk.SizeBytes)
                    // The opened device is not the size the user saw: refuse rather than guess.
                    openProblem = Strings.ResultSizeMismatch(disk.SizeBytes, session.RawDisk.Length);
                if (openProblem is not null) _log.Error("disk.open", openProblem);

                // ---- 4. try the plan steps in order ----
                FirmwareBaseline? baseline = null;
                foreach (var step in openProblem is null ? plan.Steps : [])
                {
                    if (ct.IsCancellationRequested)
                    {
                        canceled = true;
                        break;
                    }
                    _log.Info("step.start", Strings.LogStepStart(step.Method.GetDisplayName()), step.Method);

                    MethodAttempt attempt;
                    if (step.Method == EraseMethod.Overwrite)
                    {
                        attempt = RunOverwrite(session);
                    }
                    else
                    {
                        if (baseline is null && request.FirmwareVerify != VerifyMode.None)
                            baseline = CaptureBaseline(session);
                        attempt = await RunFirmwareAsync(session, step.Method, baseline).ConfigureAwait(false);
                    }

                    _attempts.Add(attempt);
                    foreach (string warning in attempt.CriticalWarnings)
                        if (!_criticalWarnings.Contains(warning)) _criticalWarnings.Add(warning);
                    _log.Info("step.end", Strings.LogStepEnd(step.Method.GetDisplayName(), Strings.AttemptOutcomeName(attempt.Outcome)), step.Method, attempt.Status);

                    if (attempt.Outcome == AttemptOutcome.Succeeded)
                    {
                        success = true;
                        break;
                    }
                    if (attempt.Outcome == AttemptOutcome.Canceled)
                    {
                        canceled = true;
                        break;
                    }
                    if (attempt.Outcome == AttemptOutcome.Failed && attempt.BlocksFallback)
                    {
                        _log.Error("step.blocked", Strings.LogFallbackBlocked(step.Method.GetDisplayName()), step.Method);
                        break;
                    }
                }

                // ---- 5. finalize: let Windows forget the old partition table ----
                if (success)
                {
                    _relay.Stage(EraseStage.Finalizing, _attempts[^1].Method);
                    Finalize(session);
                }
            }
            finally
            {
                try
                {
                    session.Dispose();
                    _log.Info("disk.close", Strings.LogSessionClosed);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    _log.Warn("disk.close", Strings.UnexpectedError(ex.Message));
                }
            }

            if (openProblem is not null) return Finish(EraseOutcome.Failed, openProblem);
            if (success)
            {
                var decisive = _attempts[^1];
                return Finish(EraseOutcome.Succeeded, Strings.ResultSucceeded(decisive.Method.GetDisplayName(),
                    Strings.SanitizationLevelName(decisive.Method.GetSanitizationLevel()), Strings.VerificationName(decisive.Verification)));
            }
            if (canceled) return Finish(EraseOutcome.Canceled, Strings.ResultCanceled(AnyStateChanged));

            var last = _attempts.Count > 0 ? _attempts[^1] : null;
            string detail = last is null ? "" : $"[{last.Method.GetDisplayName()}] {last.FailureMessage}";
            return Finish(EraseOutcome.Failed, Strings.ResultFailed(detail, AnyStateChanged));
        }

        private FirmwareBaseline? CaptureBaseline(IDiskSession session)
        {
            try
            {
                return FirmwareVerifier.Capture(session.RawDisk, _log);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _log.Warn("verify.baseline", Strings.UnexpectedError(ex.Message));
                return null;
            }
        }

        private MethodAttempt RunOverwrite(IDiskSession session)
        {
            var started = _time.GetUtcNow();
            try
            {
                var attempt = service._overwrite.Execute(session.RawDisk, request.Overwrite, _relay, _log, ct);
                return Sanitized(attempt, EraseMethod.Overwrite);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                return FirmwareSupport.Failed(EraseMethod.Overwrite, started, _time, _log, Strings.UnexpectedError(ex.Message), null,
                    stateChanged: true, blocksFallback: true);
            }
        }

        private async Task<MethodAttempt> RunFirmwareAsync(IDiskSession session, EraseMethod method, FirmwareBaseline? baseline)
        {
            var started = _time.GetUtcNow();
            var eraser = service._erasers.FirstOrDefault(e => e.Family == method.GetFamily());
            if (eraser is null)
                return FirmwareSupport.NotAttempted(method, started, _time, _log, Strings.NoEraserForMethod);

            _relay.Stage(EraseStage.FirmwareErasing, method, Strings.ProgressFirmware(method.GetDisplayName()));
            MethodAttempt attempt;
            try
            {
                attempt = Sanitized(await eraser.ExecuteAsync(session, method, request.FirmwareTimeout, _relay, _log, ct).ConfigureAwait(false), method);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // The eraser broke its contract. Nothing is known about the device: stop, do not pile on more commands.
                return FirmwareSupport.Failed(method, started, _time, _log, Strings.UnexpectedError(ex.Message), null,
                    stateChanged: true, blocksFallback: true, Strings.FirmwareStateUnknownWarning);
            }

            if (attempt.Outcome != AttemptOutcome.Succeeded || baseline is null || request.FirmwareVerify == VerifyMode.None)
                return attempt;

            // ---- post-erase read-back: data that was there before must not be there any more ----
            _relay.Stage(EraseStage.Verifying, method);
            FirmwareVerification verification;
            try
            {
                verification = FirmwareVerifier.Verify(session.RawDisk, baseline, request.FirmwareVerify, _log, ct,
                    (done, total) => _relay.Report(new EraseProgress
                    {
                        Stage = EraseStage.Verifying,
                        Method = method,
                        BytesDone = done,
                        BytesTotal = total,
                        Percent = total > 0 ? done * 100.0 / total : null,
                        Message = Strings.ProgressVerifying(Strings.VerifyModeName(request.FirmwareVerify)),
                    }));
            }
            catch (OperationCanceledException)
            {
                // The firmware erase itself is complete and confirmed by the device; only the extra check was skipped.
                _log.Warn("verify.firmware", Strings.FirmwareVerifyCanceled, method);
                return attempt with { Verification = VerificationOutcome.Inconclusive };
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _log.Warn("verify.firmware", Strings.UnexpectedError(ex.Message), method);
                return attempt with { Verification = VerificationOutcome.Inconclusive };
            }

            if (verification.Outcome == VerificationOutcome.Failed)
            {
                // The device said "done" but old data is still readable: this is NOT a successful erase.
                return attempt with
                {
                    Outcome = AttemptOutcome.Failed,
                    Verification = VerificationOutcome.Failed,
                    FailureMessage = verification.Message,
                    BlocksFallback = false,
                };
            }
            return attempt with { Verification = verification.Outcome };
        }

        /// <summary>Enforces the attempt invariants no matter what a component returned.</summary>
        private static MethodAttempt Sanitized(MethodAttempt attempt, EraseMethod expected)
        {
            ArgumentNullException.ThrowIfNull(attempt);
            if (attempt.Method != expected)
                throw new InvalidOperationException($"Component reported method {attempt.Method} instead of {expected}.");
            if (attempt.Outcome == AttemptOutcome.Succeeded)
            {
                // Success with a failed verification or unwritten ranges is a contradiction: it is a failure.
                if (attempt.Verification == VerificationOutcome.Failed || attempt.UnwrittenRanges.Count > 0)
                    return attempt with { Outcome = AttemptOutcome.Failed, BlocksFallback = false, FailureMessage = Strings.OverwriteFailedGeneric };
                return attempt with { BlocksFallback = false };
            }
            if (attempt.Outcome == AttemptOutcome.NotAttempted) return attempt with { BlocksFallback = false };
            return attempt;
        }

        private void Finalize(IDiskSession session)
        {
            try
            {
                var delete = session.DeleteDriveLayout();
                if (delete.Succeeded) _log.Info("finalize.delete-layout", Strings.LogLayoutDeleted);
                else _log.Warn("finalize.delete-layout", Strings.LogLayoutDeleteFailed, null, DeviceStatus.FromWin32(delete.Win32Error));
                var update = session.UpdateProperties();
                if (update.Succeeded) _log.Info("finalize.update-properties", Strings.LogPropertiesUpdated);
                else _log.Warn("finalize.update-properties", Strings.LogPropertiesUpdateFailed, null, DeviceStatus.FromWin32(update.Win32Error));
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _log.Warn("finalize", Strings.UnexpectedError(ex.Message));
            }
        }

        private EraseResult Finish(EraseOutcome outcome, string message, SafetyCheckResult? refusal = null)
        {
            var decisive = _attempts.Count > 0 ? _attempts[^1] : null;
            bool success = outcome == EraseOutcome.Succeeded && decisive is { Outcome: AttemptOutcome.Succeeded };
            if (outcome == EraseOutcome.Succeeded && !success)
            {
                outcome = EraseOutcome.Failed;
                message = Strings.OverwriteFailedGeneric;
            }
            if (success) _log.Info("result", message);
            else _log.Error("result", message);

            return new EraseResult
            {
                Outcome = outcome,
                Disk = _disk,
                RequestedMethod = request.Method,
                MethodUsed = success ? decisive!.Method : null,
                Attempts = _attempts.ToArray(),
                Log = _log.Entries,
                StartedAt = _startedAt,
                FinishedAt = _time.GetUtcNow(),
                Verification = decisive?.Verification ?? VerificationOutcome.NotRequested,
                Trim = decisive?.Trim ?? TrimOutcome.NotRequested,
                SanitizationLevel = success ? decisive!.Method.GetSanitizationLevel() : SanitizationLevel.Unknown,
                DeviceStateChanged = AnyStateChanged,
                Message = message,
                Refusal = outcome == EraseOutcome.Refused ? refusal : null,
                CriticalWarnings = _criticalWarnings.ToArray(),
            };
        }
    }
}
