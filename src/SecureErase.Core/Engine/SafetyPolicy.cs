namespace SecureErase.Core;

/// <summary>
/// The safety gate in front of every destructive action. Pure function of its inputs.
/// A protected disk is refused no matter what the request contains: there is no flag, option or token that skips it.
/// </summary>
public sealed class SafetyPolicy : ISafetyPolicy
{
    public SafetyCheckResult Validate(EraseRequest request, DiskInfo? currentDisk, IPlatformEnvironment environment) =>
        Check(request, currentDisk, environment, checkConfirmation: true);

    public SafetyCheckResult ValidateForPlanning(EraseRequest request, DiskInfo? currentDisk, IPlatformEnvironment environment) =>
        Check(request, currentDisk, environment, checkConfirmation: false);

    public void EnsureAllowed(EraseRequest request, DiskInfo? currentDisk, IPlatformEnvironment environment)
    {
        var result = Validate(request, currentDisk, environment);
        if (!result.Allowed) throw new SafetyViolationException(result);
    }

    private static SafetyCheckResult Check(EraseRequest request, DiskInfo? disk, IPlatformEnvironment environment, bool checkConfirmation)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(environment);

        if (!environment.IsElevated)
            return SafetyCheckResult.Refuse(SafetyViolation.NotElevated, Strings.NotElevated);
        if (disk is null)
            return SafetyCheckResult.Refuse(SafetyViolation.DiskNotFound, Strings.DiskNotFound);
        if (disk.Index != request.DiskIndex || request.ExpectedIdentity is null || !disk.Identity.Matches(request.ExpectedIdentity))
            return SafetyCheckResult.Refuse(SafetyViolation.IdentityMismatch, Strings.IdentityMismatch);
        if (disk.IsProtected)
            return SafetyCheckResult.Refuse(SafetyViolation.ProtectedDisk, disk.ProtectedReason);
        if (disk.IsReadOnly)
            return SafetyCheckResult.Refuse(SafetyViolation.ReadOnlyDisk, Strings.ReadOnlyDisk);
        if (disk.SizeBytes <= 0 || disk.LogicalSectorSize <= 0 || disk.PhysicalSectorSize < disk.LogicalSectorSize
            || disk.PhysicalSectorSize % disk.LogicalSectorSize != 0 || disk.SizeBytes < disk.LogicalSectorSize)
            return SafetyCheckResult.Refuse(SafetyViolation.InvalidDisk, Strings.InvalidDisk);

        if (!Enum.IsDefined(request.Method))
            return SafetyCheckResult.Refuse(SafetyViolation.InvalidOptions, Strings.OptionsUnknownMethod);
        if (!Enum.IsDefined(request.FirmwareVerify))
            return SafetyCheckResult.Refuse(SafetyViolation.InvalidOptions, Strings.OptionsUnknownVerify);
        if (request.FirmwareTimeout is { } timeout && timeout <= TimeSpan.Zero)
            return SafetyCheckResult.Refuse(SafetyViolation.InvalidOptions, Strings.OptionsTimeout);
        bool overwritePossible = request.Method == EraseMethod.Overwrite
            || (request.Method == EraseMethod.Auto && request.AllowOverwriteFallback);
        if (overwritePossible)
        {
            var options = OverwriteEngine.Validate(request.Overwrite, disk.SizeBytes, disk.LogicalSectorSize, disk.PhysicalSectorSize);
            if (!options.Allowed) return options;
        }

        if (checkConfirmation && !ConfirmationPhrase.Matches(disk, request.ConfirmationToken))
            return SafetyCheckResult.Refuse(SafetyViolation.ConfirmationMismatch, Strings.ConfirmationMismatch(ConfirmationPhrase.For(disk)));

        return SafetyCheckResult.Ok;
    }

    public IReadOnlyList<string> GetWarnings(DiskInfo disk, EraseMethod method)
    {
        ArgumentNullException.ThrowIfNull(disk);
        var warnings = new List<string>();

        if (disk.IsDynamic) warnings.Add(Strings.WarnDynamicDisk);
        var spanning = disk.Volumes.Where(v => v.SpansMultipleDisks).ToArray();
        if (spanning.Length > 0)
        {
            var others = spanning.SelectMany(v => v.DiskIndexes).Where(i => i != disk.Index).Distinct().Order()
                .Select(Strings.DiskLabel);
            warnings.Add(Strings.WarnSpanningVolumes(string.Join(", ", spanning.Select(v => v.DisplayName)), string.Join(", ", others)));
        }
        if (disk.HasOtherBootablePartition) warnings.Add(Strings.WarnOtherBootable);
        if (disk.BusType is BusType.Virtual or BusType.FileBackedVirtual or BusType.Iscsi or BusType.FibreChannel)
            warnings.Add(Strings.WarnRemoteOrVirtual(disk.BusType.ToString()));
        if (disk.BusType is BusType.Raid) warnings.Add(Strings.WarnRaid);
        if (disk.IsRemovable) warnings.Add(Strings.WarnRemovable);
        if (disk.IsOffline) warnings.Add(Strings.WarnOffline);
        if (disk.Volumes.Count > 0)
            warnings.Add(Strings.WarnVolumesLost(string.Join(", ", disk.Volumes.Select(v => v.DisplayName))));

        if (method == EraseMethod.Overwrite && disk.IsSsd != false)
            warnings.Add(disk.IsSsd == true ? Strings.WarnSsdOverwrite : Strings.WarnUnknownMediaOverwrite);
        if (method is EraseMethod.NvmeSanitizeCryptoErase or EraseMethod.NvmeSanitizeBlockErase)
            warnings.Add(Strings.WarnNvmeSanitizeWholeSubsystem);
        if (method is EraseMethod.AtaSecurityEraseEnhanced or EraseMethod.AtaSecurityErase)
            warnings.Add(Strings.WarnAtaSecurityErase);
        if (method.GetFamily() is EraseMethodFamily.Nvme or EraseMethodFamily.Ata or EraseMethodFamily.ReinitializeMedia)
            warnings.Add(Strings.WarnFirmwareNoCancel);
        if (method == EraseMethod.WindowsReinitializeMedia) warnings.Add(Strings.WarnReinitialize);
        return warnings;
    }
}
