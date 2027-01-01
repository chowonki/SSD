using static SecureErase.Core.FirmwareSupport;

namespace SecureErase.Core;

/// <summary>
/// NVMe firmware erase: Sanitize (crypto erase / block erase) and Format NVM with a secure erase setting.
/// <para>Sanitize is first sent with IOCTL_STORAGE_PROTOCOL_COMMAND; when the storage stack refuses that (documented
/// as WinPE-only before Windows 11), the SCSI SANITIZE command translated by StorNVMe is tried. Success is reported
/// only when the Sanitize Status log (81h) shows a successful completion of the action this call requested.</para>
/// <para>Sanitize acts on the whole NVM subsystem and a Format with secure erase may act on every namespace. Because
/// other namespaces appear as other disks (possibly the system disk), these methods are refused unless the controller
/// verifiably has a single namespace.</para>
/// </summary>
public sealed class NvmeFirmwareEraser : IFirmwareEraser
{
    private const byte OpcodeFormatNvm = 0x80;
    private const byte OpcodeSanitize = 0x84;
    private const uint SanactBlockErase = 2;
    private const uint SanactCryptoErase = 4;
    private const byte ScsiOpSanitize = 0x48;
    private const byte ScsiSanitizeBlockErase = 0x02;
    private const byte ScsiSanitizeCryptoErase = 0x03;
    private const int Windows11Build = 22000;

    private readonly TimeProvider _time;

    public NvmeFirmwareEraser(TimeProvider? timeProvider = null) => _time = timeProvider ?? TimeProvider.System;

    /// <summary>Delay between Sanitize Status log polls.</summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(2);
    /// <summary>Upper bound for a sanitize when neither the request nor the device gives one.</summary>
    public TimeSpan DefaultSanitizeTimeout { get; init; } = TimeSpan.FromHours(6);
    /// <summary>Upper bound for Format NVM when the request gives none.</summary>
    public TimeSpan DefaultFormatTimeout { get; init; } = TimeSpan.FromHours(1);
    /// <summary>How many consecutive failed log reads are tolerated while polling.</summary>
    public int MaxConsecutivePollFailures { get; init; } = 30;

    public EraseMethodFamily Family => EraseMethodFamily.Nvme;

    private static readonly EraseMethod[] Methods =
    [
        EraseMethod.NvmeSanitizeCryptoErase, EraseMethod.NvmeSanitizeBlockErase,
        EraseMethod.NvmeFormatCryptoErase, EraseMethod.NvmeFormatUserDataErase,
    ];

    // =================================================================================================================
    // Queries
    // =================================================================================================================

    internal static (NvmeIdentifyController? Data, int Win32Error) ReadController(INvmeDevice nvme)
    {
        NvmeDataResult result;
        try { result = nvme.IdentifyController(); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return (null, Win32IoException.ErrorGenFailure); }
        if (!result.Succeeded) return (null, result.Win32Error);
        if (result.Data.Length < NvmeIdentifyController.DataLength) return (null, Win32IoException.ErrorInvalidData);
        var data = NvmeIdentifyController.Parse(result.Data);
        return data.IsPlausible ? (data, 0) : (null, Win32IoException.ErrorInvalidData);
    }

    internal static (NvmeIdentifyNamespace? Data, int Win32Error) ReadNamespace(INvmeDevice nvme)
    {
        NvmeDataResult result;
        try { result = nvme.IdentifyNamespace(); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return (null, Win32IoException.ErrorGenFailure); }
        if (!result.Succeeded) return (null, result.Win32Error);
        if (result.Data.Length < NvmeIdentifyNamespace.DataLength) return (null, Win32IoException.ErrorInvalidData);
        var data = NvmeIdentifyNamespace.Parse(result.Data);
        return data.Nsze == 0 ? (null, Win32IoException.ErrorInvalidData) : (data, 0);
    }

    /// <summary>Reads the Sanitize Status log: controller scope first, then namespace scope.</summary>
    internal static (NvmeSanitizeStatusLog? Log, int Win32Error) ReadSanitizeLog(INvmeDevice nvme)
    {
        int firstError = 0;
        foreach (var scope in new[] { NvmeQueryScope.Adapter, NvmeQueryScope.Device })
        {
            NvmeDataResult result;
            try { result = nvme.GetLogPage(NvmeSanitizeStatusLog.LogId, NvmeSanitizeStatusLog.DataLength, scope); }
            catch (Exception ex) when (ex is not OutOfMemoryException) { result = new NvmeDataResult { Win32Error = Win32IoException.ErrorGenFailure }; }
            if (result.Succeeded && result.Data.Length >= NvmeSanitizeStatusLog.DataLength)
                return (NvmeSanitizeStatusLog.Parse(result.Data), 0);
            if (firstError == 0) firstError = result.Succeeded ? Win32IoException.ErrorInvalidData : result.Win32Error;
        }
        return (null, firstError);
    }

    /// <summary>
    /// True only when it is certain that the controller has exactly one namespace: NN == 1, or namespace management
    /// reports that all allocated capacity belongs to this namespace.
    /// </summary>
    public static bool IsSingleNamespace(NvmeIdentifyController controller, NvmeIdentifyNamespace? ns)
    {
        if (controller.NumberOfNamespaces == 1) return true;
        if (!controller.NamespaceManagementSupported || ns is null || ns.NvmCapacity == UInt128.Zero) return false;
        if (controller.TotalNvmCapacity < controller.UnallocatedNvmCapacity) return false;
        return controller.TotalNvmCapacity - controller.UnallocatedNvmCapacity == ns.NvmCapacity;
    }

    // =================================================================================================================
    // Probe
    // =================================================================================================================

    public IReadOnlyList<MethodCapability> Probe(IDiskSession session, IPlatformEnvironment environment, IEraseLog log)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(log);

        var nvme = session.Nvme;
        if (session.Disk.BusType != BusType.Nvme || nvme is null)
            return Methods.Select(m => Capability(m, MethodAvailability.NotSupported, CapabilityBlockReason.WrongProtocol)).ToArray();

        var (controller, controllerError) = ReadController(nvme);
        if (controller is null)
        {
            var status = DeviceStatus.FromWin32(controllerError);
            log.Warn("nvme.identify-controller", Strings.NvmeIdentifyFailed, null, status);
            return Methods.Select(m => Capability(m, MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed, probeStatus: status)).ToArray();
        }

        var (ns, nsError) = ReadNamespace(nvme);
        if (ns is null) log.Warn("nvme.identify-namespace", Strings.NvmeIdentifyNamespaceFailed, null, DeviceStatus.FromWin32(nsError));
        var (sanitizeLog, logError) = controller.SanitizeSupported ? ReadSanitizeLog(nvme) : (null, 0);
        if (controller.SanitizeSupported && sanitizeLog is null)
            log.Warn("nvme.sanitize-log", Strings.NvmeSanitizeLogFailed, null, DeviceStatus.FromWin32(logError));
        bool single = IsSingleNamespace(controller, ns);
        bool modern = environment.IsWindowsPE || environment.OSVersion.Build >= Windows11Build;

        var result = new List<MethodCapability>(4);
        foreach (var method in new[] { EraseMethod.NvmeSanitizeCryptoErase, EraseMethod.NvmeSanitizeBlockErase })
        {
            bool crypto = method == EraseMethod.NvmeSanitizeCryptoErase;
            if (!(crypto ? controller.CryptoEraseSanitizeSupported : controller.BlockEraseSanitizeSupported))
                result.Add(Capability(method, MethodAvailability.NotSupported, CapabilityBlockReason.NotSupportedByDevice));
            else if (!single)
                result.Add(Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.MultipleNamespaces, Strings.NvmeMultipleNamespaces));
            else if (sanitizeLog is null)
                // Without the status log a completion could never be confirmed, so never start.
                result.Add(Capability(method, MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed, Strings.NvmeSanitizeLogFailed,
                    probeStatus: DeviceStatus.FromWin32(logError)));
            else if (sanitizeLog.IsInProgress)
                result.Add(Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.SanitizeInProgress));
            else
            {
                TimeSpan? estimate = crypto ? sanitizeLog.EstimatedCryptoEraseTime : sanitizeLog.EstimatedBlockEraseTime;
                if (sanitizeLog.IsFailed)
                    // Failure mode: a new sanitize is the documented way out, so it stays selectable.
                    result.Add(Capability(method, modern ? MethodAvailability.Available : MethodAvailability.AvailableUnconfirmed,
                        CapabilityBlockReason.PreviousSanitizeFailed, Strings.SanitizeRetryAfterFailure, estimate: estimate));
                else if (modern)
                    result.Add(Capability(method, MethodAvailability.Available, estimate: estimate));
                else
                    result.Add(Capability(method, MethodAvailability.AvailableUnconfirmed, CapabilityBlockReason.RestrictedByOperatingSystem, estimate: estimate));
            }
        }

        foreach (var method in new[] { EraseMethod.NvmeFormatCryptoErase, EraseMethod.NvmeFormatUserDataErase })
        {
            bool crypto = method == EraseMethod.NvmeFormatCryptoErase;
            if (!controller.FormatNvmSupported || (crypto && !controller.CryptoEraseFormatSupported))
                result.Add(Capability(method, MethodAvailability.NotSupported, CapabilityBlockReason.NotSupportedByDevice));
            else if (ns is null)
                result.Add(Capability(method, MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed, Strings.NvmeIdentifyNamespaceFailed,
                    probeStatus: DeviceStatus.FromWin32(nsError)));
            else if (ns.UsesExtendedLbaFormatIndex)
                result.Add(Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.NotSupportedByDevice, Strings.NvmeExtendedLbaFormat));
            else if (!single)
                // The NSID of this disk cannot be determined reliably, and the erase may apply to all namespaces.
                result.Add(Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.MultipleNamespaces, Strings.NvmeMultipleNamespaces));
            else if (sanitizeLog is { IsInProgress: true })
                result.Add(Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.SanitizeInProgress));
            else if (sanitizeLog is { IsFailed: true })
                result.Add(Capability(method, MethodAvailability.Blocked, CapabilityBlockReason.PreviousSanitizeFailed));
            else if (environment.IsWindowsPE)
                result.Add(Capability(method, MethodAvailability.Available));
            else
                result.Add(Capability(method, MethodAvailability.AvailableUnconfirmed, CapabilityBlockReason.RestrictedByOperatingSystem));
        }
        return result;
    }

    // =================================================================================================================
    // Execute
    // =================================================================================================================

    public async Task<MethodAttempt> ExecuteAsync(IDiskSession session, EraseMethod method, TimeSpan? timeout,
        IProgress<EraseProgress>? progress, IEraseLog log, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(log);
        if (method.GetFamily() != EraseMethodFamily.Nvme) throw new ArgumentException("Not an NVMe method.", nameof(method));
        if (!session.IsExclusive) throw new ArgumentException("An exclusive session is required.", nameof(session));

        var started = _time.GetUtcNow();
        try
        {
            if (cancellationToken.IsCancellationRequested) return Canceled(method, started, _time, log);
            var nvme = session.Nvme;
            if (session.Disk.BusType != BusType.Nvme || nvme is null)
                return NotAttempted(method, started, _time, log, Strings.BlockReasonText(CapabilityBlockReason.WrongProtocol));

            var (controller, controllerError) = ReadController(nvme);
            if (controller is null)
                return NotAttempted(method, started, _time, log, Strings.NvmeIdentifyFailed, DeviceStatus.FromWin32(controllerError));
            var (ns, nsError) = ReadNamespace(nvme);
            if (!IsSingleNamespace(controller, ns))
                return NotAttempted(method, started, _time, log, Strings.NvmeMultipleNamespaces);

            return method is EraseMethod.NvmeSanitizeCryptoErase or EraseMethod.NvmeSanitizeBlockErase
                ? await SanitizeAsync(session, nvme, controller, method, timeout, progress, log, started, cancellationToken).ConfigureAwait(false)
                : Format(nvme, controller, ns, nsError, method, timeout, progress, log, started, cancellationToken);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return Failed(method, started, _time, log, Strings.UnexpectedError(ex.Message), null, stateChanged: true, blocksFallback: true,
                Strings.FirmwareStateUnknownWarning);
        }
    }

    // ---- Sanitize ---------------------------------------------------------------------------------------------------

    private async Task<MethodAttempt> SanitizeAsync(IDiskSession session, INvmeDevice nvme, NvmeIdentifyController controller,
        EraseMethod method, TimeSpan? timeout, IProgress<EraseProgress>? progress, IEraseLog log, DateTimeOffset started, CancellationToken ct)
    {
        bool crypto = method == EraseMethod.NvmeSanitizeCryptoErase;
        uint sanact = crypto ? SanactCryptoErase : SanactBlockErase;
        if (!(crypto ? controller.CryptoEraseSanitizeSupported : controller.BlockEraseSanitizeSupported))
            return NotAttempted(method, started, _time, log, Strings.BlockReasonText(CapabilityBlockReason.NotSupportedByDevice));

        var (before, beforeError) = ReadSanitizeLog(nvme);
        if (before is null)
            return NotAttempted(method, started, _time, log, Strings.NvmeSanitizeLogFailed, DeviceStatus.FromWin32(beforeError));
        log.Info("nvme.sanitize.status", Strings.NvmeSanitizeStatusLine(Describe(before)), method);
        if (before.IsInProgress)
            return NotAttempted(method, started, _time, log, Strings.BlockReasonText(CapabilityBlockReason.SanitizeInProgress));

        TimeSpan? estimate = crypto ? before.EstimatedCryptoEraseTime : before.EstimatedBlockEraseTime;
        var limit = timeout ?? EstimateTimeout(estimate);

        if (ct.IsCancellationRequested) return Canceled(method, started, _time, log);

        // ---- point of no return: path 1, IOCTL_STORAGE_PROTOCOL_COMMAND ----
        NvmeCommandResult direct;
        try
        {
            direct = nvme.SendAdminCommand(new NvmeAdminCommand
            {
                Opcode = OpcodeSanitize,
                NamespaceId = 0,
                Cdw10 = sanact, // AUSE = 0 (restricted completion), no-deallocate = 0
                AdapterRequest = true,
                TimeoutSeconds = 60,
            });
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            direct = new NvmeCommandResult { Win32Error = Win32IoException.ErrorGenFailure };
        }
        var decisive = direct.ToDeviceStatus();
        log.Info("nvme.sanitize.start", Strings.CommandSent("NVMe Sanitize (IOCTL_STORAGE_PROTOCOL_COMMAND)"), method, decisive);

        bool accepted = direct.IsSuccess;
        if (!accepted)
        {
            var (check, _) = ReadSanitizeLog(nvme);
            if (check is { IsInProgress: true })
            {
                log.Warn("nvme.sanitize.start", Strings.SanitizeRunningDespiteError, method, decisive);
                accepted = true;
            }
            else if (direct.Win32Error != 0 ? !IsRefusalCode(direct.Win32Error) : direct.ReturnStatus is 0 or 5 or 6)
            {
                // Not a clean refusal (time-out, device error, pending/busy/overrun): the device may have acted.
                return Failed(method, started, _time, log, Strings.FirmwareStartUnconfirmed, decisive, stateChanged: true, blocksFallback: false);
            }
        }

        // ---- path 2: SCSI SANITIZE translated by StorNVMe (IMMED = 0, so it blocks until the sanitize ends) ----
        if (!accepted)
        {
            if (ct.IsCancellationRequested) return Canceled(method, started, _time, log);
            var cdb = new byte[10];
            cdb[0] = ScsiOpSanitize;
            cdb[1] = crypto ? ScsiSanitizeCryptoErase : ScsiSanitizeBlockErase; // IMMED = 0, AUSE = 0
            ReportFirmware(progress, method, null, _time.GetUtcNow() - started, estimate, Strings.ProgressFirmwareBlocking(method.GetDisplayName()));
            // A sanitize continues across the reset that follows an expired pass-through timeout, and the status log
            // is polled below, so a shortened command timeout is safe here.
            int scsiTimeout = ToTimeoutSeconds(limit);
            if (scsiTimeout > PassThroughLimits.MaxTimeoutSeconds)
            {
                var cap = TimeSpan.FromSeconds(PassThroughLimits.MaxTimeoutSeconds);
                log.Warn("nvme.sanitize.timeout", Strings.PassThroughTimeoutClamped(Strings.FormatDuration(limit), Strings.FormatDuration(cap)), method);
                scsiTimeout = PassThroughLimits.MaxTimeoutSeconds;
            }
            ScsiCommandResult scsi;
            try
            {
                scsi = session.Scsi.Execute(new ScsiCommand { Cdb = cdb, Direction = DataDirection.None, TimeoutSeconds = scsiTimeout });
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                scsi = new ScsiCommandResult { Win32Error = Win32IoException.ErrorGenFailure };
            }
            var scsiStatus = ToStatus(scsi);
            log.Info("nvme.sanitize.start.scsi", Strings.CommandSent("SCSI SANITIZE"), method, scsiStatus);

            if (scsi.IsGood)
            {
                accepted = true;
            }
            else
            {
                var (check, _) = ReadSanitizeLog(nvme);
                if (check is { IsInProgress: true })
                {
                    log.Warn("nvme.sanitize.start.scsi", Strings.SanitizeRunningDespiteError, method, scsiStatus);
                    accepted = true;
                }
                else if (scsi.Win32Error != 0 && !IsRefusalCode(scsi.Win32Error))
                {
                    return Failed(method, started, _time, log, Strings.FirmwareStartUnconfirmed, scsiStatus, stateChanged: true, blocksFallback: false);
                }
                else
                {
                    return NotAttempted(method, started, _time, log,
                        Strings.NvmeSanitizeRefused(decisive.ToString(), scsiStatus.ToString()), decisive);
                }
            }
        }

        // ---- poll the Sanitize Status log until the device reports the end ----
        long pollStart = _time.GetTimestamp();
        int failures = 0;
        int lastError = 0;
        string progressText = Strings.ProgressFirmware(method.GetDisplayName());
        ReportFirmware(progress, method, 0, _time.GetUtcNow() - started, estimate, progressText);

        while (true)
        {
            var (current, error) = ReadSanitizeLog(nvme);
            if (current is not null)
            {
                failures = 0;
                if (!current.IsInProgress)
                {
                    log.Info("nvme.sanitize.done", Strings.NvmeSanitizeStatusLine(Describe(current)), method);
                    if (current.IsFailed)
                        return Failed(method, started, _time, log, Strings.SanitizeFailedByDevice, decisive, stateChanged: true,
                            blocksFallback: true, Strings.SanitizeFailureModeWarning);
                    if (current.IsSuccess && current.SanitizeAction == sanact)
                        return Succeeded(method, started, _time, log, Strings.FirmwareConfirmed(method.GetDisplayName()));
                    // "Never sanitized", a reserved state, or a success that belongs to a different action.
                    return Failed(method, started, _time, log, Strings.SanitizeNotConfirmed, decisive, stateChanged: true, blocksFallback: false);
                }
                double? percent = current.ProgressPercent;
                TimeSpan? remaining = estimate is { } e && percent is { } p ? e * Math.Max(0, 1 - (p / 100.0)) : null;
                ReportFirmware(progress, method, percent, _time.GetUtcNow() - started, remaining, progressText);
            }
            else
            {
                lastError = error;
                if (++failures > MaxConsecutivePollFailures)
                    return Failed(method, started, _time, log, Strings.SanitizeStatusLost, DeviceStatus.FromWin32(lastError), stateChanged: true,
                        blocksFallback: true, Strings.SanitizeStillRunningWarning);
            }

            if (_time.GetElapsedTime(pollStart) >= limit)
                return Failed(method, started, _time, log, Strings.SanitizeTimeout(Strings.FormatDuration(limit)),
                    current is null ? DeviceStatus.FromWin32(lastError) : decisive, stateChanged: true, blocksFallback: true,
                    Strings.SanitizeStillRunningWarning);

            // Once started, a sanitize cannot be aborted: the cancellation token is deliberately ignored here.
            await Task.Delay(PollInterval, _time, CancellationToken.None).ConfigureAwait(false);
        }
    }

    private TimeSpan EstimateTimeout(TimeSpan? estimate)
    {
        if (estimate is not { } e || e <= TimeSpan.Zero) return DefaultSanitizeTimeout;
        var padded = e + e + TimeSpan.FromMinutes(10);
        return padded > DefaultSanitizeTimeout ? padded : DefaultSanitizeTimeout;
    }

    private static DeviceStatus ToStatus(ScsiCommandResult scsi)
    {
        if (scsi.Win32Error != 0) return DeviceStatus.FromWin32(scsi.Win32Error);
        var status = new DeviceStatus { Win32Error = 0, ScsiStatus = scsi.ScsiStatus };
        var sense = scsi.Sense;
        if (sense.Length >= 14 && (sense[0] & 0x7F) is 0x70 or 0x71)
            return status with { SenseKey = (byte)(sense[2] & 0x0F), Asc = sense[12], Ascq = sense[13] };
        if (sense.Length >= 4 && (sense[0] & 0x7F) is 0x72 or 0x73)
            return status with { SenseKey = (byte)(sense[1] & 0x0F), Asc = sense[2], Ascq = sense[3] };
        return status;
    }

    private static string Describe(NvmeSanitizeStatusLog log) =>
        $"state={log.State} SPROG=0x{log.Sprog:X4} SSTAT=0x{log.Sstat:X4} SCDW10=0x{log.Scdw10:X8}";

    // ---- Format NVM -------------------------------------------------------------------------------------------------

    private MethodAttempt Format(INvmeDevice nvme, NvmeIdentifyController controller, NvmeIdentifyNamespace? ns, int nsError,
        EraseMethod method, TimeSpan? timeout, IProgress<EraseProgress>? progress, IEraseLog log, DateTimeOffset started, CancellationToken ct)
    {
        bool crypto = method == EraseMethod.NvmeFormatCryptoErase;
        if (!controller.FormatNvmSupported || (crypto && !controller.CryptoEraseFormatSupported))
            return NotAttempted(method, started, _time, log, Strings.BlockReasonText(CapabilityBlockReason.NotSupportedByDevice));
        if (ns is null)
            return NotAttempted(method, started, _time, log, Strings.NvmeIdentifyNamespaceFailed, DeviceStatus.FromWin32(nsError));

        if (ns.UsesExtendedLbaFormatIndex)
            return NotAttempted(method, started, _time, log, Strings.NvmeExtendedLbaFormat);

        // Keep the current LBA format, metadata and protection settings; only request the secure erase.
        uint cdw10 = ns.BuildFormatCdw10(crypto ? 2 : 1);
        var limit = timeout ?? DefaultFormatTimeout;
        if (ct.IsCancellationRequested) return Canceled(method, started, _time, log);

        ReportFirmware(progress, method, null, _time.GetUtcNow() - started, null, Strings.ProgressFirmwareBlocking(method.GetDisplayName()));

        // ---- point of no return (Format NVM blocks until the format has finished) ----
        // The single-namespace check has passed. With NN == 1 the NSID is necessarily 1; otherwise let the driver
        // fill in the NSID of the namespace behind this disk handle.
        bool explicitNsid = controller.NumberOfNamespaces == 1;
        NvmeCommandResult result;
        try
        {
            result = nvme.SendAdminCommand(new NvmeAdminCommand
            {
                Opcode = OpcodeFormatNvm,
                NamespaceId = explicitNsid ? 1u : 0u,
                Cdw10 = cdw10,
                AdapterRequest = explicitNsid,
                TimeoutSeconds = ToTimeoutSeconds(limit),
            });
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            result = new NvmeCommandResult { Win32Error = Win32IoException.ErrorGenFailure };
        }
        var status = result.ToDeviceStatus();
        log.Info("nvme.format", Strings.CommandSent($"NVMe Format NVM (CDW10=0x{cdw10:X})"), method, status);

        if (result.IsSuccess)
            return Succeeded(method, started, _time, log, Strings.FirmwareConfirmed(method.GetDisplayName()));

        // Refused by the OS / driver before reaching the device: nothing changed.
        const uint statusInvalidRequest = 3, statusNotSupported = 0xFF;
        bool refused = result.Win32Error != 0
            ? IsRefusalCode(result.Win32Error)
            : result.ReturnStatus is statusInvalidRequest or statusNotSupported;
        if (refused)
            return NotAttempted(method, started, _time, log, Strings.NvmeFormatRefused(status.ToString()), status);

        // The device reported an error or the command timed out: the format may have started.
        bool mayStillRun = result.Win32Error is Win32IoException.ErrorSemTimeout or Win32IoException.ErrorNotReady
            or Win32IoException.ErrorDevNotExist or Win32IoException.ErrorDeviceNotConnected;
        return mayStillRun
            ? Failed(method, started, _time, log, Strings.NvmeFormatFailed(status.ToString()), status, stateChanged: true, blocksFallback: true,
                Strings.FirmwareStateUnknownWarning)
            : Failed(method, started, _time, log, Strings.NvmeFormatFailed(status.ToString()), status, stateChanged: true, blocksFallback: false);
    }
}
