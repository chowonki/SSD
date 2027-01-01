namespace SecureErase.Core;

/// <summary>
/// Decides which methods are tried and in which order. Pure function.
/// <para>Auto: every selectable firmware method in <see cref="EraseMethods.AutoPreferenceOrder"/> (NVMe sanitize
/// crypto &gt; block, NVMe format crypto &gt; user data, ATA sanitize crypto &gt; block, ATA security erase enhanced
/// &gt; normal, Windows reinitialize), then the software overwrite when the request allows the fallback.</para>
/// <para>Explicit method: that method only. An explicit method is never replaced by another one.</para>
/// </summary>
public sealed class EraseMethodPlanner : IEraseMethodPlanner
{
    public ErasePlan CreatePlan(DiskInfo disk, EraseCapabilities capabilities, EraseRequest request, SafetyCheckResult safety,
        IPlatformEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentNullException.ThrowIfNull(capabilities);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(safety);

        var steps = new List<ErasePlanStep>();
        var skipped = new List<MethodCapability>();
        var warnings = new List<string>();

        if (!safety.Allowed)
        {
            return new ErasePlan
            {
                Disk = disk,
                RequestedMethod = request.Method,
                Steps = steps,
                Safety = safety,
            };
        }

        if (request.Method == EraseMethod.Auto)
        {
            foreach (var method in EraseMethods.AutoPreferenceOrder)
            {
                var capability = capabilities.Get(method);
                if (capability.IsSelectable)
                    steps.Add(new ErasePlanStep(method, capability, steps.Count == 0
                        ? Strings.PlanFirstChoice(method.GetDisplayName())
                        : Strings.PlanNextChoice(method.GetDisplayName())));
                else
                    skipped.Add(capability);
            }

            var overwrite = capabilities.Get(EraseMethod.Overwrite);
            if (!request.AllowOverwriteFallback)
            {
                skipped.Add(overwrite with { BlockReasonText = Strings.PlanOverwriteFallbackDisabled });
            }
            else if (overwrite.IsSelectable)
            {
                bool only = steps.Count == 0;
                steps.Add(new ErasePlanStep(EraseMethod.Overwrite, overwrite, only ? Strings.PlanOverwriteOnly : Strings.PlanOverwriteFallback));
                if (only) warnings.Add(Strings.PlanNoFirmwareMethod);
            }
            else
            {
                skipped.Add(overwrite);
            }
        }
        else
        {
            var capability = capabilities.Get(request.Method);
            if (capability.IsSelectable)
                steps.Add(new ErasePlanStep(request.Method, capability, Strings.PlanExplicit(request.Method.GetDisplayName())));
            else
                skipped.Add(capability);
        }

        if (steps.Count == 0)
            warnings.Add(Strings.PlanNoSteps);
        else if (steps[0].Capability.Availability == MethodAvailability.AvailableUnconfirmed)
            warnings.Add(Strings.PlanFirstStepUnconfirmed(steps[0].Method.GetDisplayName()));
        if (steps.Count > 0 && steps[0].Method.IsFirmware() && steps.Any(s => s.Method == EraseMethod.Overwrite))
            warnings.Add(Strings.PlanFallbackNotice);

        return new ErasePlan
        {
            Disk = disk,
            RequestedMethod = request.Method,
            Steps = steps,
            Skipped = skipped,
            Warnings = warnings,
            Safety = safety,
            EstimatedDuration = steps.Count > 0 ? steps[0].Capability.EstimatedDuration : null,
        };
    }
}
