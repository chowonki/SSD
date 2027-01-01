using static SecureErase.Core.FirmwareSupport;

namespace SecureErase.Core;

/// <summary>
/// IOCTL_STORAGE_REINITIALIZE_MEDIA. Microsoft states that there is "no guarantee as to the successful deletion", so a
/// TRUE return is never reported as success by itself. Success additionally requires independent evidence:
/// <list type="bullet">
/// <item>read-back: blocks that held recognizable data before the IOCTL read back different (or the samples taken
/// before prove nothing and the NVMe evidence below exists), and no sampled block is unchanged; or</item>
/// <item>NVMe: the Sanitize Status log changed to a successful completion compared with its content before the call.</item>
/// </list>
/// Without such evidence (for example on a blank disk) the attempt ends as Failed with "could not be confirmed", and
/// an Auto plan continues with the next method.
/// </summary>
public sealed class ReinitializeMediaEraser : IFirmwareEraser
{
    private const int MinimumBuild = 14393;        // Windows 10 1607

    private readonly TimeProvider _time;
    private readonly Random? _sampleRandom;

    public ReinitializeMediaEraser(TimeProvider? timeProvider = null) : this(timeProvider, null) { }

    /// <summary>Test constructor with deterministic sample offsets.</summary>
    public ReinitializeMediaEraser(TimeProvider? timeProvider, Random? sampleRandom)
    {
        _time = timeProvider ?? TimeProvider.System;
        _sampleRandom = sampleRandom;
    }

    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(2);
    public TimeSpan DefaultTimeout { get; init; } = TimeSpan.FromHours(2);
    /// <summary>How many consecutive failed Sanitize Status log reads are tolerated while polling.</summary>
    public int MaxConsecutivePollFailures { get; init; } = 30;

    public EraseMethodFamily Family => EraseMethodFamily.ReinitializeMedia;

    public IReadOnlyList<MethodCapability> Probe(IDiskSession session, IPlatformEnvironment environment, IEraseLog log)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(environment);
        const EraseMethod method = EraseMethod.WindowsReinitializeMedia;
        if (!environment.IsWindowsPE && environment.OSVersion.Build < MinimumBuild)
            return [Capability(method, MethodAvailability.NotSupported, CapabilityBlockReason.RestrictedByOperatingSystem, Strings.ReinitializeOsTooOld)];
        if (NamespaceGuard(session) is { } blocked)
            return [Capability(method, blocked.Availability, blocked.Reason, blocked.Text, probeStatus: blocked.Status)];
        // Whether the device stack implements the IOCTL can only be found out by calling it; a refusal changes nothing.
        return [Capability(method, MethodAvailability.AvailableUnconfirmed, CapabilityBlockReason.None, Strings.ReinitializeUnconfirmed)];
    }

    /// <summary>
    /// On NVMe the storage stack turns this IOCTL into Format NVM (secure erase) or Sanitize, which can act on every
    /// namespace of the controller - and the other namespaces are other disks, possibly the system disk. Same rule as
    /// <see cref="NvmeFirmwareEraser"/>: refused unless the controller verifiably has a single namespace; when that
    /// cannot be read, the method is not selectable. Returns null when the method may be used.
    /// </summary>
    private static (MethodAvailability Availability, CapabilityBlockReason Reason, string Text, DeviceStatus? Status)? NamespaceGuard(IDiskSession session)
    {
        if (session.Disk.BusType != BusType.Nvme) return null;
        if (session.Nvme is not { } nvme)
            return (MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed, Strings.NvmeIdentifyFailed, null);
        var (controller, error) = NvmeFirmwareEraser.ReadController(nvme);
        if (controller is null)
            return (MethodAvailability.Unknown, CapabilityBlockReason.ProbeFailed, Strings.NvmeIdentifyFailed, DeviceStatus.FromWin32(error));
        var (ns, _) = NvmeFirmwareEraser.ReadNamespace(nvme);
        return NvmeFirmwareEraser.IsSingleNamespace(controller, ns)
            ? null
            : (MethodAvailability.Blocked, CapabilityBlockReason.MultipleNamespaces, Strings.NvmeMultipleNamespaces, null);
    }

    public async Task<MethodAttempt> ExecuteAsync(IDiskSession session, EraseMethod method, TimeSpan? timeout,
        IProgress<EraseProgress>? progress, IEraseLog log, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(log);
        if (method != EraseMethod.WindowsReinitializeMedia) throw new ArgumentException("Not the reinitialize method.", nameof(method));
        if (!session.IsExclusive) throw new ArgumentException("An exclusive session is required.", nameof(session));

        var started = _time.GetUtcNow();
        try
        {
            if (cancellationToken.IsCancellationRequested) return Canceled(method, started, _time, log);

            if (NamespaceGuard(session) is { } blocked)
                return NotAttempted(method, started, _time, log, blocked.Text, blocked.Status);

            // Evidence "before".
            var nvme = session.Disk.BusType == BusType.Nvme ? session.Nvme : null;
            NvmeSanitizeStatusLog? logBefore = nvme is null ? null : NvmeFirmwareEraser.ReadSanitizeLog(nvme).Log;
            if (logBefore is { IsInProgress: true })
                return NotAttempted(method, started, _time, log, Strings.BlockReasonText(CapabilityBlockReason.SanitizeInProgress));
            var baseline = FirmwareVerifier.Capture(session.RawDisk, log, FirmwareVerifier.DefaultSampleCount, _sampleRandom);

            if (cancellationToken.IsCancellationRequested) return Canceled(method, started, _time, log);
            var limit = timeout ?? DefaultTimeout;
            ReportFirmware(progress, method, null, _time.GetUtcNow() - started, null, Strings.ProgressFirmwareBlocking(method.GetDisplayName()));

            // ---- point of no return ----
            // The structure form (Windows 11 / Server 2022) conveys the timeout; builds that only know the legacy form
            // answer with a parameter error, which means nothing was done, and the NULL form is tried instead.
            var result = session.ReinitializeMedia(new ReinitializeMediaOptions((uint)ToTimeoutSeconds(limit)));
            log.Info("reinitialize.ioctl", Strings.CommandSent("IOCTL_STORAGE_REINITIALIZE_MEDIA (STORAGE_REINITIALIZE_MEDIA)"), method,
                DeviceStatus.FromWin32(result.Win32Error));
            if (result.Win32Error is Win32IoException.ErrorInvalidParameter or Win32IoException.ErrorInsufficientBuffer)
            {
                result = session.ReinitializeMedia(null);
                log.Info("reinitialize.ioctl", Strings.CommandSent("IOCTL_STORAGE_REINITIALIZE_MEDIA (NULL)"), method,
                    DeviceStatus.FromWin32(result.Win32Error));
            }
            var status = DeviceStatus.FromWin32(result.Win32Error);

            if (!result.Succeeded)
            {
                if (IsRefusalCode(result.Win32Error) || result.Win32Error == Win32IoException.ErrorWriteProtect)
                    return NotAttempted(method, started, _time, log, Strings.ReinitializeRefused(Strings.Win32ErrorText(result.Win32Error)), status);
                bool gone = result.Win32Error is Win32IoException.ErrorSemTimeout or Win32IoException.ErrorNotReady
                    or Win32IoException.ErrorDevNotExist or Win32IoException.ErrorDeviceNotConnected;
                return gone
                    ? Failed(method, started, _time, log, Strings.ReinitializeFailed(Strings.Win32ErrorText(result.Win32Error)), status,
                        stateChanged: true, blocksFallback: true, Strings.FirmwareStateUnknownWarning)
                    : Failed(method, started, _time, log, Strings.ReinitializeFailed(Strings.Win32ErrorText(result.Win32Error)), status,
                        stateChanged: true, blocksFallback: false);
            }

            // ---- the IOCTL returned TRUE: look for independent evidence ----
            bool nvmeConfirmed = false;
            if (nvme is not null)
            {
                long pollStart = _time.GetTimestamp();
                NvmeSanitizeStatusLog? logAfter;
                int failures = 0;
                bool seenInProgress = false;
                while (true)
                {
                    logAfter = NvmeFirmwareEraser.ReadSanitizeLog(nvme).Log;
                    if (logAfter is null)
                    {
                        // The log was readable before (or already showed a running sanitize): a failed read now is a
                        // busy controller, not "finished". Never continue to another method on top of a sanitize that
                        // may still be running. A log that was never readable proves nothing either way.
                        if (logBefore is null && !seenInProgress) break;
                        if (++failures > MaxConsecutivePollFailures)
                            return Failed(method, started, _time, log, Strings.SanitizeStatusLost, status, stateChanged: true,
                                blocksFallback: true, Strings.SanitizeStillRunningWarning);
                    }
                    else
                    {
                        failures = 0;
                        if (!logAfter.IsInProgress) break;
                        seenInProgress = true;
                        ReportFirmware(progress, method, logAfter.ProgressPercent, _time.GetUtcNow() - started, null, Strings.ProgressFirmware(method.GetDisplayName()));
                    }
                    if (_time.GetElapsedTime(pollStart) >= limit)
                        return Failed(method, started, _time, log, Strings.SanitizeTimeout(Strings.FormatDuration(limit)), status,
                            stateChanged: true, blocksFallback: true, Strings.SanitizeStillRunningWarning);
                    await Task.Delay(PollInterval, _time, CancellationToken.None).ConfigureAwait(false);
                }
                if (logAfter is { IsFailed: true })
                    return Failed(method, started, _time, log, Strings.SanitizeFailedByDevice, status, stateChanged: true, blocksFallback: true,
                        Strings.SanitizeFailureModeWarning);
                // Only a log that CHANGED to success can be attributed to this call.
                nvmeConfirmed = logAfter is { IsSuccess: true } && logBefore is not null
                    && (logBefore.Sstat != logAfter.Sstat || logBefore.Scdw10 != logAfter.Scdw10 || !logBefore.IsSuccess);
                if (nvmeConfirmed) log.Info("reinitialize.nvme-log", Strings.ReinitializeNvmeLogConfirmed, method);
            }

            var verification = FirmwareVerifier.Verify(session.RawDisk, baseline, VerifyMode.Sample, log, CancellationToken.None);
            if (verification.Outcome == VerificationOutcome.Failed)
                return Failed(method, started, _time, log, verification.Message, status, stateChanged: true, blocksFallback: false)
                    with { Verification = VerificationOutcome.Failed };
            if (verification.Outcome == VerificationOutcome.Passed || nvmeConfirmed)
                return Succeeded(method, started, _time, log, Strings.FirmwareConfirmed(method.GetDisplayName()))
                    with { Verification = verification.Outcome };

            return Failed(method, started, _time, log, Strings.ReinitializeUnconfirmedResult, status, stateChanged: true, blocksFallback: false)
                with { Verification = verification.Outcome };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return Failed(method, started, _time, log, Strings.UnexpectedError(ex.Message), null, stateChanged: true, blocksFallback: true,
                Strings.FirmwareStateUnknownWarning);
        }
    }
}
