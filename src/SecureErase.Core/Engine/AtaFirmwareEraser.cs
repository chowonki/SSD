using System.Text;
using static SecureErase.Core.FirmwareSupport;

namespace SecureErase.Core;

/// <summary>
/// ATA firmware erase: SANITIZE DEVICE (CRYPTO SCRAMBLE EXT / BLOCK ERASE EXT) and the Security feature set
/// (SET PASSWORD, ERASE PREPARE, ERASE UNIT). Commands go through <see cref="IDiskSession.Ata"/>; when that IOCTL is
/// not implemented by the driver stack (Win32 error 1 or 50) the SAT tunnel (<see cref="SatAtaPassThrough"/>) is used.
/// <para>Rules this class never breaks:</para>
/// <list type="bullet">
/// <item>No state-changing command is sent when IDENTIFY DEVICE shows security frozen, locked, already enabled or
/// the attempt counter expired.</item>
/// <item>The device state is re-read with IDENTIFY DEVICE after every state-changing step; decisions are based on
/// what the device reports, not on what a command returned.</item>
/// <item>Sanitize success requires SANITIZE STATUS EXT "completed without error" and "not in progress" after a
/// sanitize that this call started; Security Erase success requires ERASE UNIT without error and security disabled.</item>
/// <item>If a password set by this tool cannot be removed again, the attempt blocks any fallback and tells the user
/// the password.</item>
/// </list>
/// </summary>
public sealed class AtaFirmwareEraser : IFirmwareEraser
{
    /// <summary>The User password Microsoft mandates for ATA Security commands in WinPE (31 characters, zero padded
    /// to 32 bytes). A fixed, documented password also keeps the drive recoverable if the erase is interrupted.</summary>
    public const string SecurityPassword = "AutoATAWindowsString12345678901";

    private const byte CmdIdentify = 0xEC;
    private const byte CmdSanitize = 0xB4;
    private const byte CmdSecuritySetPassword = 0xF1;
    private const byte CmdSecurityUnlock = 0xF2;
    private const byte CmdSecurityErasePrepare = 0xF3;
    private const byte CmdSecurityEraseUnit = 0xF4;
    private const byte CmdSecurityDisablePassword = 0xF6;
    private const ushort FeatureSanitizeStatus = 0x0000;
    private const ushort FeatureCryptoScramble = 0x0011;
    private const ushort FeatureBlockErase = 0x0012;
    private const ulong SignatureCryptoScramble = 0x43727970; // "Cryp"
    private const ulong SignatureBlockErase = 0x426B4572;     // "BkEr"
    private const int ShortTimeoutSeconds = 30;

    private readonly TimeProvider _time;

    public AtaFirmwareEraser(TimeProvider? timeProvider = null) => _time = timeProvider ?? TimeProvider.System;

    /// <summary>Delay between SANITIZE STATUS EXT polls and between post-erase IDENTIFY retries.</summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Upper bound for a sanitize when neither the request nor the device gives one.</summary>
    public TimeSpan DefaultSanitizeTimeout { get; init; } = TimeSpan.FromHours(4);

    /// <summary>How many consecutive failed status polls are tolerated before giving up.</summary>
    public int MaxConsecutivePollFailures { get; init; } = 30;

    public EraseMethodFamily Family => EraseMethodFamily.Ata;

    private static readonly EraseMethod[] Methods =
    [
        EraseMethod.AtaSanitizeCryptoScramble, EraseMethod.AtaSanitizeBlockErase,
        EraseMethod.AtaSecurityEraseEnhanced, EraseMethod.AtaSecurityErase,
    ];

    /// <summary>Bus types on which an ATA device may sit (directly or behind a SAT bridge / HBA).</summary>
    private static bool MayCarryAta(BusType bus) => bus is BusType.Ata or BusType.Sata or BusType.Usb or BusType.Sas
        or BusType.Raid or BusType.Scsi or BusType.Ieee1394 or BusType.Unknown;

    // =================================================================================================================
    // Transport / IDENTIFY
    // =================================================================================================================

    private sealed record Link(IAtaPassThrough Transport, bool ViaSat, AtaIdentifyData? Identify, AtaCommandResult IdentifyResult,
        bool PassThroughUnavailable);

    private static (AtaIdentifyData? Data, AtaCommandResult Result) Identify(IAtaPassThrough transport)
    {
        AtaCommandResult result;
        try
        {
            result = transport.Execute(new AtaCommand
            {
                Command = CmdIdentify,
                Count = 1,
                Device = 0xA0,
                Direction = DataDirection.In,
                DataInLength = AtaIdentifyData.DataLength,
                TimeoutSeconds = ShortTimeoutSeconds,
            });
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return (null, new AtaCommandResult { Win32Error = Win32IoException.ErrorGenFailure });
        }

        bool registersBad = result.RegistersValid
            && (result.Status & (AtaCommandResult.StatusErr | AtaCommandResult.StatusDf)) != 0;
        if (result.Win32Error != 0 || registersBad || result.DataIn.Length != AtaIdentifyData.DataLength
            || result.DataIn.AsSpan().IndexOfAnyExcept((byte)0) < 0)
            return (null, result);

        var data = AtaIdentifyData.Parse(result.DataIn);
        return data.IsAtapi ? (null, result) : (data, result);
    }

    private static Link Connect(IDiskSession session, IEraseLog log, EraseMethod? method)
    {
        var (data, result) = Identify(session.Ata);
        if (data is not null) return new Link(session.Ata, false, data, result, false);
        log.Warn("ata.identify", Strings.AtaIdentifyFailedDirect, method, result.ToDeviceStatus());

        if (!IsUnsupportedCode(result.Win32Error)) return new Link(session.Ata, false, null, result, false);

        var sat = new SatAtaPassThrough(session.Scsi);
        var (satData, satResult) = Identify(sat);
        if (satData is not null)
        {
            log.Info("ata.identify.sat", Strings.AtaUsingSat, method);
            return new Link(sat, true, satData, satResult, false);
        }
        log.Warn("ata.identify.sat", Strings.AtaIdentifyFailedSat, method, satResult.ToDeviceStatus());
        return new Link(sat, true, null, result, true);
    }

    private static AtaCommandResult Send(IAtaPassThrough transport, AtaCommand command)
    {
        try
        {
            return transport.Execute(command);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Transports must not throw for I/O failures; treat a misbehaving one as an unknown failure.
            return new AtaCommandResult { Win32Error = Win32IoException.ErrorGenFailure };
        }
    }

    private static AtaSanitizeStatus QuerySanitizeStatus(IAtaPassThrough transport, out AtaCommandResult raw)
    {
        raw = Send(transport, new AtaCommand
        {
            Command = CmdSanitize,
            Features = FeatureSanitizeStatus,
            Device = 0x40,
            Is48Bit = true,
            TimeoutSeconds = ShortTimeoutSeconds,
        });
        return AtaSanitizeStatus.FromResult(raw);
    }

    /// <summary>The device (or OS) definitely rejected the command: a refusal Win32 code, or valid registers with ERR.</summary>
    private static bool ClearlyRejected(AtaCommandResult r) =>
        r.Win32Error != 0
            ? IsRefusalCode(r.Win32Error)
            : r.RegistersValid && (r.Status & AtaCommandResult.StatusErr) != 0;

    // =================================================================================================================
    // Probe
    // =================================================================================================================

    public IReadOnlyList<MethodCapability> Probe(IDiskSession session, IPlatformEnvironment environment, IEraseLog log) =>
        Probe(session, environment, log, out _);

    /// <summary>Same as the interface method, additionally returning the decoded ATA Security state.</summary>
    public IReadOnlyList<MethodCapability> Probe(IDiskSession session, IPlatformEnvironment environment, IEraseLog log,
        out AtaSecurityState? security)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(log);
        security = null;

        if (!MayCarryAta(session.Disk.BusType))
            return Methods.Select(m => Capability(m, MethodAvailability.NotSupported, CapabilityBlockReason.WrongProtocol)).ToArray();

        var link = Connect(session, log, null);
        if (link.Identify is null)
        {
            var status = link.IdentifyResult.ToDeviceStatus();
            return link.PassThroughUnavailable
                ? Methods.Select(m => Capability(m, MethodAvailability.NotSupported, CapabilityBlockReason.PassThroughUnavailable, probeStatus: status)).ToArray()
                : Methods.Select(m => Capability(m, MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed, probeStatus: status)).ToArray();
        }

        var id = link.Identify;
        security = id.Security;
        var result = new List<MethodCapability>(4);

        // ---- Sanitize ----
        AtaSanitizeStatus? sanitize = null;
        AtaCommandResult? sanitizeRaw = null;
        if (id.SanitizeSupported && (id.CryptoScrambleSupported || id.BlockEraseSupported) && !id.Security.Locked)
        {
            sanitize = QuerySanitizeStatus(link.Transport, out var raw);
            sanitizeRaw = raw;
            if (!sanitize.CommandSucceeded)
                log.Warn("ata.sanitize.status", Strings.AtaSanitizeStatusFailed, null, raw.ToDeviceStatus());
        }
        result.Add(ProbeSanitize(EraseMethod.AtaSanitizeCryptoScramble, id.SanitizeSupported && id.CryptoScrambleSupported, id, sanitize, sanitizeRaw, environment));
        result.Add(ProbeSanitize(EraseMethod.AtaSanitizeBlockErase, id.SanitizeSupported && id.BlockEraseSupported, id, sanitize, sanitizeRaw, environment));

        // ---- Security erase ----
        result.Add(ProbeSecurity(EraseMethod.AtaSecurityEraseEnhanced, id, environment));
        result.Add(ProbeSecurity(EraseMethod.AtaSecurityErase, id, environment));
        return result;
    }

    private static MethodCapability ProbeSanitize(EraseMethod method, bool supported, AtaIdentifyData id, AtaSanitizeStatus? status,
        AtaCommandResult? raw, IPlatformEnvironment environment)
    {
        if (!supported) return Capability(method, MethodAvailability.NotSupported, CapabilityBlockReason.NotSupportedByDevice);
        if (id.Security.Locked)
            return Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.AtaSecurityLocked, freeze: FreezeState.Unknown);

        var probeStatus = raw?.ToDeviceStatus();
        if (status is null) return Capability(method, MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed, freeze: FreezeState.Unknown);

        if (status.CommandAborted)
        {
            return status.ErrorReason switch
            {
                // Failure state: a new sanitize is the documented (and only) way out, so it stays selectable.
                AtaSanitizeErrorReason.SanitizeUnsuccessful => Capability(method, Selectable(environment),
                    CapabilityBlockReason.PreviousSanitizeFailed, Strings.SanitizeRetryAfterFailure, FreezeState.Unknown, probeStatus: probeStatus),
                AtaSanitizeErrorReason.SanitizeFrozen => Capability(method, MethodAvailability.Blocked,
                    CapabilityBlockReason.AtaSanitizeFrozen, freeze: FreezeState.Frozen, probeStatus: probeStatus),
                _ => Capability(method, MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed, freeze: FreezeState.Unknown, probeStatus: probeStatus),
            };
        }
        if (!status.CommandSucceeded)
        {
            // The status query itself was refused by the OS / bridge: the erase command would be refused the same way.
            bool refused = raw is not null && raw.Win32Error != 0 && IsRefusalCode(raw.Win32Error);
            return refused
                ? Capability(method, MethodAvailability.NotSupported, CapabilityBlockReason.RestrictedByOperatingSystem,
                    Strings.AtaSanitizeBlockedByOs, FreezeState.Unknown, probeStatus: probeStatus)
                : Capability(method, MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed, freeze: FreezeState.Unknown, probeStatus: probeStatus);
        }
        if (!status.StatusBitsValid)
            // Without the high-order COUNT byte completion could never be confirmed, so never start.
            return Capability(method, MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed,
                Strings.AtaSanitizeStatusUnreadable, FreezeState.Unknown, probeStatus: probeStatus);
        if (status.InProgress)
            return Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.SanitizeInProgress, freeze: FreezeState.NotFrozen);
        if (status.Frozen)
            return Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.AtaSanitizeFrozen, freeze: FreezeState.Frozen);

        return environment.IsWindowsPE
            ? Capability(method, MethodAvailability.Available, freeze: FreezeState.NotFrozen)
            : Capability(method, MethodAvailability.AvailableUnconfirmed, CapabilityBlockReason.RestrictedByOperatingSystem, freeze: FreezeState.NotFrozen);
    }

    private static MethodAvailability Selectable(IPlatformEnvironment environment) =>
        environment.IsWindowsPE ? MethodAvailability.Available : MethodAvailability.AvailableUnconfirmed;

    private static MethodCapability ProbeSecurity(EraseMethod method, AtaIdentifyData id, IPlatformEnvironment environment)
    {
        var sec = id.Security;
        bool enhanced = method == EraseMethod.AtaSecurityEraseEnhanced;
        TimeSpan? estimate = enhanced ? sec.EnhancedEraseTime : sec.NormalEraseTime;
        var freeze = sec.Frozen ? FreezeState.Frozen : FreezeState.NotFrozen;

        if (!sec.Supported || (enhanced && !sec.EnhancedEraseSupported))
            return Capability(method, MethodAvailability.NotSupported, CapabilityBlockReason.NotSupportedByDevice);
        var block = SecurityBlockReason(sec);
        if (block != CapabilityBlockReason.None)
            return Capability(method, MethodAvailability.Blocked, block, freeze: freeze, estimate: estimate);
        return environment.IsWindowsPE
            ? Capability(method, MethodAvailability.Available, freeze: freeze, estimate: estimate)
            : Capability(method, MethodAvailability.AvailableUnconfirmed, CapabilityBlockReason.RestrictedByOperatingSystem, freeze: freeze, estimate: estimate);
    }

    private static CapabilityBlockReason SecurityBlockReason(AtaSecurityState sec)
    {
        if (sec.Frozen) return CapabilityBlockReason.AtaSecurityFrozen;
        if (sec.Locked) return CapabilityBlockReason.AtaSecurityLocked;
        if (sec.Enabled) return CapabilityBlockReason.AtaSecurityEnabled;
        if (sec.CountExpired) return CapabilityBlockReason.AtaSecurityCountExpired;
        return CapabilityBlockReason.None;
    }

    // =================================================================================================================
    // Execute
    // =================================================================================================================

    public async Task<MethodAttempt> ExecuteAsync(IDiskSession session, EraseMethod method, TimeSpan? timeout,
        IProgress<EraseProgress>? progress, IEraseLog log, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(log);
        if (method.GetFamily() != EraseMethodFamily.Ata) throw new ArgumentException("Not an ATA method.", nameof(method));
        if (!session.IsExclusive) throw new ArgumentException("An exclusive session is required.", nameof(session));

        var started = _time.GetUtcNow();
        try
        {
            return method is EraseMethod.AtaSanitizeCryptoScramble or EraseMethod.AtaSanitizeBlockErase
                ? await SanitizeAsync(session, method, timeout, progress, log, started, cancellationToken).ConfigureAwait(false)
                : await SecurityEraseAsync(session, method, timeout, progress, log, started, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Unknown point of failure: assume the worst about the device state.
            return Failed(method, started, _time, log, Strings.UnexpectedError(ex.Message), null, stateChanged: true, blocksFallback: true,
                Strings.FirmwareStateUnknownWarning);
        }
    }

    // ---- Sanitize ---------------------------------------------------------------------------------------------------

    private async Task<MethodAttempt> SanitizeAsync(IDiskSession session, EraseMethod method, TimeSpan? timeout,
        IProgress<EraseProgress>? progress, IEraseLog log, DateTimeOffset started, CancellationToken ct)
    {
        bool crypto = method == EraseMethod.AtaSanitizeCryptoScramble;
        if (ct.IsCancellationRequested) return Canceled(method, started, _time, log);

        var link = Connect(session, log, method);
        if (link.Identify is null)
            return NotAttempted(method, started, _time, log, Strings.AtaIdentifyFailed, link.IdentifyResult.ToDeviceStatus());
        var id = link.Identify;
        if (!id.SanitizeSupported || !(crypto ? id.CryptoScrambleSupported : id.BlockEraseSupported))
            return NotAttempted(method, started, _time, log, Strings.BlockReasonText(CapabilityBlockReason.NotSupportedByDevice));
        if (id.Security.Locked)
            return NotAttempted(method, started, _time, log, Strings.BlockReasonText(CapabilityBlockReason.AtaSecurityLocked));

        var before = QuerySanitizeStatus(link.Transport, out var beforeRaw);
        log.Info("ata.sanitize.status", Strings.AtaSanitizeStatusLine(Describe(before)), method, beforeRaw.ToDeviceStatus());
        bool failureState = before.CommandAborted && before.ErrorReason == AtaSanitizeErrorReason.SanitizeUnsuccessful;
        if (!failureState)
        {
            if (!before.CommandSucceeded)
                return NotAttempted(method, started, _time, log, Strings.AtaSanitizeStatusFailed, beforeRaw.ToDeviceStatus());
            if (!before.StatusBitsValid)
                return NotAttempted(method, started, _time, log, Strings.AtaSanitizeStatusUnreadable, beforeRaw.ToDeviceStatus());
            if (before.InProgress)
                return NotAttempted(method, started, _time, log, Strings.BlockReasonText(CapabilityBlockReason.SanitizeInProgress));
            if (before.Frozen)
                return NotAttempted(method, started, _time, log, Strings.BlockReasonText(CapabilityBlockReason.AtaSanitizeFrozen));
        }

        if (ct.IsCancellationRequested) return Canceled(method, started, _time, log);

        // ---- point of no return ----
        var start = Send(link.Transport, new AtaCommand
        {
            Command = CmdSanitize,
            Features = crypto ? FeatureCryptoScramble : FeatureBlockErase,
            Count = 0, // FAILURE MODE = 0 (restricted exit): a failed sanitize must be repeated, never silently ignored
            Lba = crypto ? SignatureCryptoScramble : SignatureBlockErase,
            Device = 0x40,
            Is48Bit = true,
            TimeoutSeconds = 60,
        });
        var startStatus = start.ToDeviceStatus();
        log.Info("ata.sanitize.start", Strings.CommandSent(crypto ? "SANITIZE / CRYPTO SCRAMBLE EXT" : "SANITIZE / BLOCK ERASE EXT"), method, startStatus);

        bool accepted = start.IsSuccess;
        if (!accepted)
        {
            // The start command did not report clean success. Ask the device what is going on before deciding.
            var check = QuerySanitizeStatus(link.Transport, out var checkRaw);
            if (check.CommandSucceeded && check.StatusBitsValid && check.InProgress)
            {
                log.Warn("ata.sanitize.start", Strings.SanitizeRunningDespiteError, method, checkRaw.ToDeviceStatus());
                accepted = true;
            }
            else if (ClearlyRejected(start))
            {
                return NotAttempted(method, started, _time, log, Strings.AtaCommandRejected("SANITIZE DEVICE", startStatus.ToString()), startStatus);
            }
            else
            {
                return Failed(method, started, _time, log, Strings.FirmwareStartUnconfirmed, startStatus, stateChanged: true, blocksFallback: false);
            }
        }

        // ---- poll SANITIZE STATUS EXT until the device reports the end ----
        var limit = timeout ?? DefaultSanitizeTimeout;
        long pollStart = _time.GetTimestamp();
        int failures = 0;
        string progressText = Strings.ProgressFirmware(method.GetDisplayName());
        ReportFirmware(progress, method, 0, _time.GetUtcNow() - started, null, progressText);

        while (true)
        {
            var status = QuerySanitizeStatus(link.Transport, out var raw);
            if (status.CommandAborted && status.ErrorReason == AtaSanitizeErrorReason.SanitizeUnsuccessful)
                return Failed(method, started, _time, log, Strings.SanitizeFailedByDevice, raw.ToDeviceStatus(), stateChanged: true,
                    blocksFallback: true, Strings.SanitizeFailureModeWarning);

            if (status.CommandSucceeded && status.StatusBitsValid)
            {
                failures = 0;
                if (!status.InProgress)
                {
                    log.Info("ata.sanitize.done", Strings.AtaSanitizeStatusLine(Describe(status)), method, raw.ToDeviceStatus());
                    return status.CompletedWithoutError
                        ? Succeeded(method, started, _time, log, Strings.FirmwareConfirmed(method.GetDisplayName()))
                        : Failed(method, started, _time, log, Strings.SanitizeNotConfirmed, raw.ToDeviceStatus(), stateChanged: true,
                            blocksFallback: true, Strings.SanitizeFailureModeWarning);
                }
                ReportFirmware(progress, method, status.ProgressPercent, _time.GetUtcNow() - started, null, progressText);
            }
            else if (++failures > MaxConsecutivePollFailures)
            {
                return Failed(method, started, _time, log, Strings.SanitizeStatusLost, raw.ToDeviceStatus(), stateChanged: true,
                    blocksFallback: true, Strings.SanitizeStillRunningWarning);
            }

            if (_time.GetElapsedTime(pollStart) >= limit)
                return Failed(method, started, _time, log, Strings.SanitizeTimeout(Strings.FormatDuration(limit)), raw.ToDeviceStatus(),
                    stateChanged: true, blocksFallback: true, Strings.SanitizeStillRunningWarning);

            // Once started, a sanitize cannot be aborted: the cancellation token is deliberately ignored here.
            await Task.Delay(PollInterval, _time, CancellationToken.None).ConfigureAwait(false);
        }
    }

    private static string Describe(AtaSanitizeStatus s)
    {
        if (s.CommandAborted) return $"aborted, reason={s.ErrorReason}";
        if (!s.CommandSucceeded) return "no status";
        if (!s.StatusBitsValid) return "status bits not returned";
        return $"completed={s.CompletedWithoutError} inProgress={s.InProgress} frozen={s.Frozen} antifreeze={s.Antifreeze} progress=0x{s.ProgressRaw:X4}";
    }

    // ---- Security erase ---------------------------------------------------------------------------------------------

    private static byte[] PasswordBlock(byte controlLow)
    {
        var block = new byte[512];
        block[0] = controlLow; // bit 0: 0 = User password; bit 1: 1 = enhanced erase (ERASE UNIT only)
        Encoding.ASCII.GetBytes(SecurityPassword, block.AsSpan(2, 32));
        return block;
    }

    private static AtaCommand SecurityCommand(byte command, byte[]? data, int timeoutSeconds) => new()
    {
        Command = command,
        Count = data is null ? (ushort)0 : (ushort)1,
        Device = 0xA0,
        Direction = data is null ? DataDirection.None : DataDirection.Out,
        DataOut = data,
        TimeoutSeconds = timeoutSeconds,
    };

    /// <summary>Timeout for SECURITY ERASE UNIT: twice the device estimate plus 30 minutes; when the estimate is
    /// missing or saturated, at least the time to write the whole disk at 30 MB/s; never less than two hours.</summary>
    public static TimeSpan EraseUnitTimeout(TimeSpan? estimate, bool estimateIsLowerBound, long diskBytes)
    {
        var bySize = TimeSpan.FromSeconds(Math.Max(0, diskBytes) / (30.0 * 1024 * 1024)) + TimeSpan.FromMinutes(30);
        var result = TimeSpan.FromHours(2);
        if (estimate is { } e)
        {
            var fromEstimate = e + e + TimeSpan.FromMinutes(30);
            if (fromEstimate > result) result = fromEstimate;
            if (!estimateIsLowerBound) return result;
        }
        return bySize > result ? bySize : result;
    }

    private async Task<MethodAttempt> SecurityEraseAsync(IDiskSession session, EraseMethod method, TimeSpan? timeout,
        IProgress<EraseProgress>? progress, IEraseLog log, DateTimeOffset started, CancellationToken ct)
    {
        bool enhanced = method == EraseMethod.AtaSecurityEraseEnhanced;
        if (ct.IsCancellationRequested) return Canceled(method, started, _time, log);

        var link = Connect(session, log, method);
        if (link.Identify is null)
            return NotAttempted(method, started, _time, log, Strings.AtaIdentifyFailed, link.IdentifyResult.ToDeviceStatus());
        var id = link.Identify;
        var sec = id.Security;
        if (!sec.Supported || (enhanced && !sec.EnhancedEraseSupported))
            return NotAttempted(method, started, _time, log, Strings.BlockReasonText(CapabilityBlockReason.NotSupportedByDevice));
        var block = SecurityBlockReason(sec);
        if (block != CapabilityBlockReason.None)
            return NotAttempted(method, started, _time, log, Strings.BlockReasonText(block));

        // ---- 0. Decide the ERASE UNIT timeout BEFORE any state change ----
        // Windows rejects pass-through requests whose timeout exceeds PassThroughLimits.MaxTimeoutSeconds. An erase
        // that the drive itself says takes longer could only be started with a shortened timeout; when that expires
        // the port driver resets the drive in the middle of the erase, with the password still set. Never start it.
        TimeSpan? estimate = enhanced ? sec.EnhancedEraseTime : sec.NormalEraseTime;
        bool lowerBound = enhanced ? id.EnhancedEraseTimeIsLowerBound : id.NormalEraseTimeIsLowerBound;
        var cap = TimeSpan.FromSeconds(PassThroughLimits.MaxTimeoutSeconds);
        if (estimate is { } needed && needed > cap)
            return NotAttempted(method, started, _time, log,
                Strings.AtaEraseTooLongForPassThrough(Strings.FormatDuration(needed), Strings.FormatDuration(cap)));
        var limit = timeout ?? EraseUnitTimeout(estimate, lowerBound, session.Disk.SizeBytes);
        if (limit > cap)
        {
            log.Warn("ata.security.timeout", Strings.PassThroughTimeoutClamped(Strings.FormatDuration(limit), Strings.FormatDuration(cap)), method);
            limit = cap;
        }

        if (ct.IsCancellationRequested) return Canceled(method, started, _time, log);
        var transport = link.Transport;
        // Reported before the password is set: nothing that is not a device command runs between the steps below.
        ReportFirmware(progress, method, null, _time.GetUtcNow() - started, estimate, Strings.ProgressFirmwareBlocking(method.GetDisplayName()));

        // ---- 1. SECURITY SET PASSWORD (User, High) ----
        var set = Send(transport, SecurityCommand(CmdSecuritySetPassword, PasswordBlock(0x00), ShortTimeoutSeconds));
        try
        {
            log.Info("ata.security.set-password", Strings.CommandSent("SECURITY SET PASSWORD"), method, set.ToDeviceStatus());

            var (afterSet, afterSetRaw) = Identify(transport);
            if (afterSet is null)
                // We cannot tell whether a password is now set. Try to remove it; unless the drive then verifiably
                // reports security disabled, stop everything and tell the user the password.
                return RollBackPassword(transport, method, started, log, Strings.AtaStateUnreadableAfterPassword,
                    afterSetRaw.ToDeviceStatus(), dataMayBeChanged: false, known: null);
            if (!afterSet.Security.Enabled)
                return NotAttempted(method, started, _time, log,
                    Strings.AtaCommandRejected("SECURITY SET PASSWORD", set.ToDeviceStatus().ToString()), set.ToDeviceStatus());

            // From here on the drive carries a password set by this tool.

            // ---- 2. SECURITY ERASE PREPARE ----
            var prepare = Send(transport, SecurityCommand(CmdSecurityErasePrepare, null, ShortTimeoutSeconds));
            log.Info("ata.security.erase-prepare", Strings.CommandSent("SECURITY ERASE PREPARE"), method, prepare.ToDeviceStatus());
            if (ClearlyRejected(prepare))
                return RollBackPassword(transport, method, started, log,
                    Strings.AtaCommandRejected("SECURITY ERASE PREPARE", prepare.ToDeviceStatus().ToString()), prepare.ToDeviceStatus(),
                    dataMayBeChanged: false, known: afterSet);

            // ---- 3. SECURITY ERASE UNIT (blocks for the whole erase; no progress information exists) ----
            var erase = Send(transport, SecurityCommand(CmdSecurityEraseUnit, PasswordBlock(enhanced ? (byte)0x02 : (byte)0x00), ToTimeoutSeconds(limit)));
            var eraseStatus = erase.ToDeviceStatus();
            log.Info("ata.security.erase-unit", Strings.CommandSent("SECURITY ERASE UNIT"), method, eraseStatus);

            // ---- 4. What does the device say now? ----
            AtaIdentifyData? post = null;
            AtaCommandResult postRaw = erase;
            for (int i = 0; i < 5 && post is null; i++)
            {
                if (i > 0) await Task.Delay(PollInterval, _time, CancellationToken.None).ConfigureAwait(false);
                (post, postRaw) = Identify(transport);
            }
            if (post is null)
                return Failed(method, started, _time, log, Strings.AtaStateUnreadableAfterErase, postRaw.ToDeviceStatus(),
                    stateChanged: true, blocksFallback: true, Strings.AtaPasswordWarning(SecurityPassword));

            log.Info("ata.security.state", Strings.AtaSecurityStateLine(post.SecurityStatusWord), method);
            if (!post.Security.Enabled && !post.Security.Locked)
            {
                return erase.IsSuccess
                    ? Succeeded(method, started, _time, log, Strings.FirmwareConfirmed(method.GetDisplayName()))
                    : Failed(method, started, _time, log, Strings.AtaEraseUnconfirmed, eraseStatus, stateChanged: true, blocksFallback: false);
            }

            // Security is still enabled (possibly locked after a reset): the erase did not complete. Remove our password.
            return RollBackPassword(transport, method, started, log,
                Strings.AtaCommandRejected("SECURITY ERASE UNIT", eraseStatus.ToString()), eraseStatus,
                dataMayBeChanged: !ClearlyRejected(erase), known: post);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Something that is not a device command (log, progress, timer) failed while the drive may carry our
            // password. Never leave through the generic handler: remove the password, or at least disclose it.
            try
            {
                return RollBackPassword(transport, method, started, log, Strings.UnexpectedError(ex.Message),
                    DeviceStatus.FromWin32(Win32IoException.ErrorGenFailure), dataMayBeChanged: true, known: null);
            }
            catch (Exception inner) when (inner is not OutOfMemoryException)
            {
                return new MethodAttempt
                {
                    Method = method,
                    Outcome = AttemptOutcome.Failed,
                    DeviceStateChanged = true,
                    BlocksFallback = true,
                    FailureMessage = Strings.UnexpectedError(ex.Message),
                    CriticalWarnings = [Strings.AtaPasswordWarning(SecurityPassword)],
                    StartedAt = started,
                    FinishedAt = _time.GetUtcNow(),
                };
            }
        }
    }

    /// <summary>Removes the password this tool set. A drive that reports LOCKED (it was reset or power-cycled during
    /// the erase) is first unlocked with SECURITY UNLOCK - exactly once, and only when it is neither frozen nor out
    /// of attempts, because every failed unlock decrements the drive's 5-attempt counter. When the removal cannot be
    /// confirmed by IDENTIFY DEVICE, the attempt blocks any fallback and carries the password warning.</summary>
    /// <param name="known">The most recent IDENTIFY data, or null to read it here.</param>
    private MethodAttempt RollBackPassword(IAtaPassThrough transport, EraseMethod method, DateTimeOffset started, IEraseLog log,
        string reason, DeviceStatus status, bool dataMayBeChanged, AtaIdentifyData? known)
    {
        known ??= Identify(transport).Data;
        if (known is { Security: { Locked: true, Frozen: false, CountExpired: false } })
        {
            var unlock = Send(transport, SecurityCommand(CmdSecurityUnlock, PasswordBlock(0x00), ShortTimeoutSeconds));
            log.Info("ata.security.unlock", Strings.CommandSent("SECURITY UNLOCK"), method, unlock.ToDeviceStatus());
        }

        var disable = Send(transport, SecurityCommand(CmdSecurityDisablePassword, PasswordBlock(0x00), ShortTimeoutSeconds));
        log.Info("ata.security.disable-password", Strings.CommandSent("SECURITY DISABLE PASSWORD"), method, disable.ToDeviceStatus());
        var (after, afterRaw) = Identify(transport);
        if (after is not null && !after.Security.Enabled && !after.Security.Locked)
        {
            log.Info("ata.security.rollback", Strings.AtaPasswordRemoved, method);
            return Failed(method, started, _time, log, reason, status, stateChanged: dataMayBeChanged, blocksFallback: false);
        }
        log.Error("ata.security.rollback", Strings.AtaPasswordNotRemoved, method, (after is null ? afterRaw : disable).ToDeviceStatus());
        return Failed(method, started, _time, log, reason + " " + Strings.AtaPasswordNotRemoved, status, stateChanged: true,
            blocksFallback: true, Strings.AtaPasswordWarning(SecurityPassword));
    }
}
