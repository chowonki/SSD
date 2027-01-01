namespace SecureErase.Core;

/// <summary>Small helpers shared by the firmware erasers.</summary>
internal static class FirmwareSupport
{
    /// <summary>Win32 codes that mean the OS / driver refused the request before it reached the device
    /// (1 invalid function, 5 access denied, 50 not supported, 87 invalid parameter, 317 blocked by the storage stack).</summary>
    public static bool IsRefusalCode(int win32Error) => win32Error is
        Win32IoException.ErrorInvalidFunction or Win32IoException.ErrorAccessDenied or Win32IoException.ErrorNotSupported
        or Win32IoException.ErrorInvalidParameter or Win32IoException.ErrorMrMidNotFound;

    /// <summary>Codes that mean "this IOCTL is not implemented by the driver stack".</summary>
    public static bool IsUnsupportedCode(int win32Error) => win32Error is
        Win32IoException.ErrorInvalidFunction or Win32IoException.ErrorNotSupported;

    public static int ToTimeoutSeconds(TimeSpan timeout) =>
        (int)Math.Clamp(Math.Ceiling(timeout.TotalSeconds), 1, int.MaxValue / 2);

    public static MethodCapability Capability(EraseMethod method, MethodAvailability availability,
        CapabilityBlockReason reason = CapabilityBlockReason.None, string? text = null,
        FreezeState freeze = FreezeState.NotApplicable, TimeSpan? estimate = null, DeviceStatus? probeStatus = null) =>
        new()
        {
            Method = method,
            Availability = availability,
            BlockReason = reason,
            BlockReasonText = text ?? Strings.BlockReasonText(reason),
            FreezeState = freeze,
            EstimatedDuration = estimate,
            SanitizationLevel = method.GetSanitizationLevel(),
            ProbeStatus = probeStatus,
        };

    public static MethodAttempt NotAttempted(EraseMethod method, DateTimeOffset started, TimeProvider time, IEraseLog log,
        string message, DeviceStatus? status = null)
    {
        log.Warn("attempt.not-attempted", message, method, status);
        return new MethodAttempt
        {
            Method = method,
            Outcome = AttemptOutcome.NotAttempted,
            FailureMessage = message,
            Status = status,
            StartedAt = started,
            FinishedAt = time.GetUtcNow(),
        };
    }

    public static MethodAttempt Canceled(EraseMethod method, DateTimeOffset started, TimeProvider time, IEraseLog log)
    {
        log.Warn("attempt.canceled", Strings.CanceledBeforeStart, method);
        return new MethodAttempt
        {
            Method = method,
            Outcome = AttemptOutcome.Canceled,
            FailureMessage = Strings.CanceledBeforeStart,
            StartedAt = started,
            FinishedAt = time.GetUtcNow(),
        };
    }

    public static MethodAttempt Failed(EraseMethod method, DateTimeOffset started, TimeProvider time, IEraseLog log,
        string message, DeviceStatus? status, bool stateChanged, bool blocksFallback, params string[] criticalWarnings)
    {
        log.Error("attempt.failed", message, method, status);
        return new MethodAttempt
        {
            Method = method,
            Outcome = AttemptOutcome.Failed,
            DeviceStateChanged = stateChanged,
            BlocksFallback = blocksFallback,
            FailureMessage = message,
            Status = status,
            CriticalWarnings = criticalWarnings,
            StartedAt = started,
            FinishedAt = time.GetUtcNow(),
        };
    }

    public static MethodAttempt Succeeded(EraseMethod method, DateTimeOffset started, TimeProvider time, IEraseLog log, string message)
    {
        log.Info("attempt.succeeded", message, method);
        return new MethodAttempt
        {
            Method = method,
            Outcome = AttemptOutcome.Succeeded,
            DeviceStateChanged = true,
            StartedAt = started,
            FinishedAt = time.GetUtcNow(),
        };
    }

    public static void ReportFirmware(IProgress<EraseProgress>? progress, EraseMethod method, double? percent, TimeSpan elapsed,
        TimeSpan? remaining, string message) =>
        progress?.Report(new EraseProgress
        {
            Stage = EraseStage.FirmwareErasing,
            Method = method,
            PassNumber = 1,
            PassCount = 1,
            Percent = percent,
            OverallPercent = percent,
            EstimatedRemaining = remaining,
            Elapsed = elapsed,
            Message = message,
        });
}
