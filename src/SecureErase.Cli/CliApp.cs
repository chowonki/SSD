using System.Globalization;
using System.Reflection;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using SecureErase.Core;

namespace SecureErase.Cli;

/// <summary>
/// The command-line front end. Uses only the <see cref="ISecureEraseService"/> facade; every destructive decision
/// (protected disks, identity re-validation, confirmation phrase) is enforced by the service, and repeated here only to
/// give the user an early, clear message.
/// </summary>
public sealed class CliApp
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.Create(UnicodeRanges.All),
    };

    private readonly Func<ISecureEraseService> _serviceFactory;
    private readonly IConsole _console;
    private readonly Func<IDisposable?> _keepAwake;

    public CliApp(Func<ISecureEraseService> serviceFactory, IConsole console) : this(serviceFactory, console, null) { }

    /// <param name="keepAwake">Blocks system idle sleep for the duration of an erase and returns the object that
    /// releases it (null when it could not be set). Defaults to <see cref="SystemSleepBlocker.TryBlock"/>.</param>
    public CliApp(Func<ISecureEraseService> serviceFactory, IConsole console, Func<IDisposable?>? keepAwake)
    {
        _serviceFactory = serviceFactory ?? throw new ArgumentNullException(nameof(serviceFactory));
        _console = console ?? throw new ArgumentNullException(nameof(console));
        _keepAwake = keepAwake ?? SystemSleepBlocker.TryBlock;
    }

    private sealed class NotElevatedException : Exception;

    /// <summary>Runs the CLI and returns the process exit code (see <see cref="ExitCodes"/>). Never throws.</summary>
    public async Task<int> RunAsync(IReadOnlyList<string> args)
    {
        var parse = CliParser.Parse(args);
        if (parse.Options is not { } options)
        {
            _console.WriteErrorLine(parse.Error ?? "");
            _console.WriteErrorLine(CliStrings.UsageHint);
            return ExitCodes.Usage;
        }

        try
        {
            switch (options.Command)
            {
                case CliCommandKind.Help:
                    _console.WriteLine(CliStrings.Help(Version));
                    return ExitCodes.Success;
                case CliCommandKind.Version:
                    _console.WriteLine($"{Strings.ProductName} {Version}");
                    return ExitCodes.Success;
                case CliCommandKind.List:
                    return RunList(OpenService(), options);
                case CliCommandKind.Info:
                    return RunInfo(OpenService(), options);
                case CliCommandKind.Erase:
                    return await RunEraseAsync(OpenService(), options).ConfigureAwait(false);
                default:
                    return await RunMenuAsync().ConfigureAwait(false);
            }
        }
        catch (NotElevatedException)
        {
            _console.WriteErrorLine(Strings.NotElevated);
            return ExitCodes.NotSupported;
        }
        catch (PlatformNotSupportedException ex)
        {
            _console.WriteErrorLine(ex.Message);
            return ExitCodes.NotSupported;
        }
        catch (NotImplementedException ex)
        {
            _console.WriteErrorLine(CliStrings.NotWired(ex.Message));
            return ExitCodes.NotSupported;
        }
        catch (SecureEraseException ex) // includes Win32IoException (message carries the Win32 code)
        {
            _console.WriteErrorLine(ex.Message);
            return ExitCodes.Failed;
        }
        catch (Exception ex)
        {
            _console.WriteErrorLine(CliStrings.Unexpected(ex.ToString()));
            return ExitCodes.Failed;
        }
    }

    private static string Version =>
        typeof(CliApp).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? typeof(CliApp).Assembly.GetName().Version?.ToString(3)
        ?? "";

    private ISecureEraseService OpenService()
    {
        var service = _serviceFactory();
        if (!service.Environment.IsElevated) throw new NotElevatedException();
        return service;
    }

    // =================================================================================================================
    // list
    // =================================================================================================================

    private int RunList(ISecureEraseService service, CliOptions options)
    {
        var disks = service.GetDisks();
        if (options.Json)
        {
            _console.WriteLine(FormatDisksJson(disks));
            return ExitCodes.Success;
        }
        PrintDiskTable(disks);
        return ExitCodes.Success;
    }

    private void PrintDiskTable(IReadOnlyList<DiskInfo> disks)
    {
        if (disks.Count == 0)
        {
            _console.WriteLine(CliStrings.NoDisks);
            return;
        }

        string[] header =
        [
            CliStrings.ColIndex, CliStrings.ColModel, CliStrings.ColSerial, CliStrings.ColSize, CliStrings.ColBus,
            CliStrings.ColMedia, CliStrings.ColLetters, CliStrings.ColProtected,
        ];
        var rows = disks.Select(d => (IReadOnlyList<string>)
        [
            d.Index.ToString(CultureInfo.InvariantCulture),
            TextLayout.Truncate(ModelName(d), 32),
            TextLayout.Truncate(Dashed(d.SerialNumber), 24),
            Strings.FormatSize(d.SizeBytes),
            d.BusType.ToString(),
            MediaName(d),
            Dashed(string.Join(", ", d.DriveLetters)),
            d.IsProtected ? d.ProtectedReason : CliStrings.Dash,
        ]).ToArray();

        var lines = TextLayout.Table(header, rows);
        for (int i = 0; i < lines.Count; i++)
        {
            bool isProtected = i >= 2 && disks[i - 2].IsProtected;
            _console.WriteLine(lines[i], isProtected ? ConsoleTone.Dim : ConsoleTone.Normal);
        }
        if (disks.Any(d => d.IsProtected))
        {
            _console.WriteLine();
            _console.WriteLine(CliStrings.ProtectedLegend, ConsoleTone.Dim);
        }
    }

    /// <summary>JSON for <c>list --json</c>: an array with one object per physical disk (stable, English, camelCase keys).</summary>
    public static string FormatDisksJson(IReadOnlyList<DiskInfo> disks)
    {
        var payload = disks.Select(d => new
        {
            index = d.Index,
            devicePath = d.DevicePath,
            vendor = d.Vendor,
            model = d.Model,
            serialNumber = d.SerialNumber,
            firmwareRevision = d.FirmwareRevision,
            sizeBytes = d.SizeBytes,
            size = Strings.FormatSize(d.SizeBytes),
            busType = d.BusType.ToString(),
            mediaType = d.IsSsd switch { true => "SSD", false => "HDD", _ => (string?)null },
            logicalSectorSize = d.LogicalSectorSize,
            physicalSectorSize = d.PhysicalSectorSize,
            partitionStyle = d.PartitionStyle.ToString(),
            isRemovable = d.IsRemovable,
            isReadOnly = d.IsReadOnly,
            isOffline = d.IsOffline,
            isDynamic = d.IsDynamic,
            driveLetters = d.DriveLetters,
            isProtected = d.IsProtected,
            protection = Enum.GetValues<DiskProtection>().Where(p => p != DiskProtection.None && d.Protection.HasFlag(p)).Select(p => p.ToString()).ToArray(),
            protectedReason = d.ProtectedReason,
            volumes = d.Volumes.Select(v => new
            {
                volumeGuidPath = v.VolumeGuidPath,
                mountPoints = v.MountPoints,
                label = v.Label,
                fileSystem = v.FileSystem,
                sizeBytes = v.SizeBytes,
                diskIndexes = v.DiskIndexes,
            }).ToArray(),
        }).ToArray();
        return JsonSerializer.Serialize(payload, JsonOptions);
    }

    // =================================================================================================================
    // info
    // =================================================================================================================

    private int RunInfo(ISecureEraseService service, CliOptions options)
    {
        var disk = service.GetDisks().FirstOrDefault(d => d.Index == options.DiskIndex);
        if (disk is null)
        {
            _console.WriteErrorLine(CliStrings.DiskNotFound(options.DiskIndex));
            return ExitCodes.Usage;
        }

        PrintDiskDetails(disk);
        _console.WriteLine();
        var capabilities = service.GetCapabilities(disk);
        PrintCapabilities(disk, capabilities);
        if (!disk.IsProtected)
        {
            _console.WriteLine();
            _console.WriteLine($"{CliStrings.LabelConfirmPhrase}: {service.GetConfirmationPhrase(disk)}");
        }
        return ExitCodes.Success;
    }

    private void PrintDiskDetails(DiskInfo disk)
    {
        _console.WriteLine(disk.DisplayName);
        void Line(string label, string value) => _console.WriteLine($"  {TextLayout.PadRight(label, 22)}: {value}");

        Line(CliStrings.LabelDevicePath, disk.DevicePath);
        Line(Strings.ReportModel, ModelName(disk));
        Line(Strings.ReportSerial, Dashed(disk.SerialNumber));
        Line(Strings.ReportFirmware, Dashed(disk.FirmwareRevision));
        Line(Strings.ReportSize, CliStrings.SizeWithBytes(Strings.FormatSize(disk.SizeBytes), disk.SizeBytes));
        Line(Strings.ReportBus, disk.BusType.ToString());
        Line(CliStrings.LabelMedia, MediaName(disk));
        Line(Strings.ReportSectorSize, $"{disk.LogicalSectorSize} / {disk.PhysicalSectorSize}");
        Line(CliStrings.LabelPartitionStyle, CliStrings.PartitionCount(disk.PartitionStyle == PartitionStyle.Unknown ? Strings.Unknown : disk.PartitionStyle.ToString().ToUpperInvariant(), disk.Partitions.Count));

        var state = new List<string>();
        if (disk.IsRemovable) state.Add(CliStrings.StateRemovable);
        if (disk.IsReadOnly) state.Add(CliStrings.StateReadOnly);
        if (disk.IsOffline) state.Add(CliStrings.StateOffline);
        if (disk.IsDynamic) state.Add(CliStrings.StateDynamic);
        if (disk.HasOtherBootablePartition) state.Add(CliStrings.StateOtherBootable);
        Line(CliStrings.LabelState, state.Count > 0 ? string.Join(", ", state) : CliStrings.StateNormal);

        _console.WriteLine($"  {CliStrings.LabelVolumes}:");
        foreach (string line in VolumeLines(disk)) _console.WriteLine("    " + line);

        if (disk.IsProtected)
            _console.WriteLine($"  {CliStrings.LabelProtected}: {disk.ProtectedReason}", ConsoleTone.Danger);
    }

    private static IReadOnlyList<string> VolumeLines(DiskInfo disk)
    {
        if (disk.Volumes.Count == 0) return [CliStrings.NoVolumes];
        return disk.Volumes.Select(v =>
        {
            string text = "- " + v.DisplayName;
            if (v.SizeBytes > 0) text += ", " + Strings.FormatSize(v.SizeBytes);
            if (v.SpansMultipleDisks) text += $" [{CliStrings.VolumeSpansOtherDisks}]";
            return text;
        }).ToArray();
    }

    private void PrintCapabilities(DiskInfo disk, EraseCapabilities capabilities)
    {
        _console.WriteLine(CliStrings.CapabilitiesTitle);
        string[] header =
        [
            CliStrings.ColMethodId, CliStrings.ColMethod, CliStrings.ColAvailability, CliStrings.ColFreeze,
            CliStrings.ColEstimate, CliStrings.ColLevel,
        ];
        var rows = capabilities.Methods.Select(m => (IReadOnlyList<string>)
        [
            m.Method.GetId(),
            m.Method.GetDisplayName(),
            Strings.AvailabilityName(m.Availability),
            FreezeName(m.FreezeState),
            m.EstimatedDuration is { } d ? Strings.FormatDuration(d) : CliStrings.Dash,
            Strings.SanitizationLevelName(m.Method.GetSanitizationLevel()),
        ]).ToArray();

        var lines = TextLayout.Table(header, rows);
        for (int i = 0; i < lines.Count; i++)
        {
            var tone = ConsoleTone.Normal;
            if (i >= 2)
            {
                var capability = capabilities.Methods[i - 2];
                tone = capability.Availability == MethodAvailability.Available ? ConsoleTone.Success
                    : capability.IsSelectable ? ConsoleTone.Warning : ConsoleTone.Dim;
            }
            _console.WriteLine("  " + lines[i], tone);
        }

        // Reasons, grouped so that a reason shared by many methods (e.g. a protected disk) is printed once.
        var reasons = capabilities.Methods
            .Select(m => (m.Method, Text: ReasonText(m)))
            .Where(x => x.Text.Length > 0)
            .GroupBy(x => x.Text)
            .ToArray();
        if (reasons.Length > 0)
        {
            _console.WriteLine();
            _console.WriteLine(CliStrings.CapabilityReasonsTitle);
            foreach (var group in reasons)
                _console.WriteLine($"  - {string.Join(", ", group.Select(x => x.Method.GetId()))}: {group.Key}");
        }

        if (capabilities.AtaSecurity is { } ata)
        {
            _console.WriteLine();
            _console.WriteLine(CliStrings.AtaSecurityTitle);
            _console.WriteLine("  " + CliStrings.AtaSecurityLine(YesNo(ata.Supported), YesNo(ata.Enabled), YesNo(ata.Locked),
                YesNo(ata.Frozen), YesNo(ata.CountExpired), YesNo(ata.EnhancedEraseSupported)));
        }

        var problems = capabilities.ProbeLog.Where(e => e.Level != EraseLogLevel.Info).ToArray();
        if (problems.Length > 0)
        {
            _console.WriteLine();
            _console.WriteLine(CliStrings.ProbeLogTitle);
            foreach (var entry in problems) _console.WriteLine("  - " + LogLine(entry), ConsoleTone.Warning);
        }
    }

    private static string ReasonText(MethodCapability capability)
    {
        string text = capability.BlockReasonText;
        if (text.Length == 0 && capability.BlockReason != CapabilityBlockReason.None) text = Strings.BlockReasonText(capability.BlockReason);
        if (capability.ProbeStatus is { } status && status.ToString().Length > 0) text = $"{text} ({status})".Trim();
        return text;
    }

    // =================================================================================================================
    // erase
    // =================================================================================================================

    /// <param name="selected">The disk the user picked in the interactive menu, or null when the disk was named on
    /// the command line. The fresh enumeration below must still show that same device under that number.</param>
    private async Task<int> RunEraseAsync(ISecureEraseService service, CliOptions options, DiskInfo? selected = null)
    {
        var disks = service.GetDisks();
        var disk = disks.FirstOrDefault(d => d.Index == options.DiskIndex);
        if (disk is null)
        {
            _console.WriteErrorLine(CliStrings.DiskNotFound(options.DiskIndex));
            return ExitCodes.Usage;
        }
        if (selected is not null && !disk.Identity.Matches(selected.Identity))
        {
            // The device behind the number changed while the user answered the menu questions (re-plug). Everything
            // below (plan, warning box, phrase) would describe a disk the user never selected.
            _console.WriteErrorLine(CliStrings.RefusedTitle);
            _console.WriteErrorLine(Strings.IdentityMismatch);
            return ExitCodes.Refused;
        }

        PrintDiskDetails(disk);
        _console.WriteLine();

        // Protected disks are refused up front; the service refuses them again (there is no override anywhere).
        if (disk.IsProtected)
        {
            _console.WriteErrorLine(CliStrings.RefusedTitle);
            _console.WriteErrorLine(disk.ProtectedReason);
            return ExitCodes.Refused;
        }

        string? reportPath = null;
        if (options.ReportPath is not null && !options.DryRun)
        {
            if (!TryResolveReportPath(options.ReportPath, disk, out reportPath, out string? reportError))
            {
                _console.WriteErrorLine(reportError!);
                return ExitCodes.Usage;
            }
        }

        // Plan (read-only): safety check without the confirmation token, capability probe, method order.
        var plan = await service.PlanAsync(options.BuildRequest(disk, "")).ConfigureAwait(false);
        if (!plan.Safety.Allowed)
        {
            _console.WriteErrorLine(CliStrings.RefusedTitle);
            _console.WriteErrorLine(plan.Safety.Message);
            return ExitCodes.Refused;
        }

        PrintPlan(plan, options);
        if (plan.Steps.Count == 0)
        {
            _console.WriteErrorLine(Strings.PlanNoSteps);
            return ExitCodes.Failed;
        }

        string phrase = service.GetConfirmationPhrase(disk);
        if (options.DryRun)
        {
            _console.WriteLine();
            _console.WriteLine(CliStrings.DryRunConfirmHint(phrase));
            _console.WriteLine(CliStrings.DryRunDone, ConsoleTone.Success);
            return ExitCodes.Success;
        }

        // Confirmation. Non-interactive needs BOTH --yes and a matching --confirm (enforced by the parser and here).
        string token;
        if (options.Yes)
        {
            // Without a prompt the phrase is the ONLY thing that ties the command line to a device. That works only
            // when the phrase is derived from a serial number no other disk shares: disk numbers change on re-plug
            // and reboot, and two same-model disks without serial numbers produce the same phrase.
            if (!HasUnambiguousPhrase(disk, disks))
            {
                _console.WriteErrorLine(CliStrings.RefusedTitle);
                _console.WriteErrorLine(CliStrings.YesNeedsUniqueSerial);
                return ExitCodes.Refused;
            }
            token = options.Confirm ?? "";
            if (!ConfirmationPhrase.Matches(disk, token))
            {
                _console.WriteErrorLine(CliStrings.RefusedTitle);
                _console.WriteErrorLine(Strings.ConfirmationMismatch(phrase));
                return ExitCodes.Refused;
            }
        }
        else
        {
            if (!_console.IsInputInteractive)
            {
                _console.WriteErrorLine(CliStrings.NonInteractiveNeedsConfirm);
                return ExitCodes.Usage;
            }

            _console.WriteLine();
            PrintWarningBox(disk, plan);
            _console.WriteLine(Strings.ConfirmationPrompt(phrase), ConsoleTone.Danger);
            _console.Write(CliStrings.ConfirmInput);
            string? typed = _console.ReadLine();
            if (string.IsNullOrWhiteSpace(typed))
            {
                _console.WriteLine(CliStrings.ConfirmCanceled);
                return ExitCodes.Canceled;
            }
            if (!ConfirmationPhrase.Matches(disk, typed))
            {
                _console.WriteErrorLine(CliStrings.RefusedTitle);
                _console.WriteErrorLine(Strings.ConfirmationMismatch(phrase));
                return ExitCodes.Refused;
            }
            token = typed.Trim();
        }

        // Execute. The request carries the identity of the disk the user saw; the service re-validates everything.
        var request = options.BuildRequest(disk, token);
        _console.WriteLine();
        _console.WriteLine(CliStrings.Starting);

        EraseResult result;
        using (var cancellation = new CancellationTokenSource())
        using (var renderer = new ProgressRenderer(_console))
        {
            int presses = 0;
            using (_console.CaptureCancelKey(() =>
            {
                bool firmware = renderer.CurrentStage == EraseStage.FirmwareErasing;
                if (Interlocked.Increment(ref presses) == 1)
                {
                    // The first Ctrl+C requests cancellation. A running firmware erase cannot be aborted; the request
                    // then only takes effect at the next cancellable point (the service decides).
                    cancellation.Cancel();
                    renderer.WriteMessage(firmware ? CliStrings.CancelRequestedFirmware : CliStrings.CancelRequested);
                }
                else
                {
                    renderer.WriteMessage(firmware ? CliStrings.CancelIgnoredFirmware : CliStrings.CancelAlreadyRequested);
                }
            }))
            {
                // Nobody touches the keyboard during a multi-hour erase: keep the idle timer from suspending the PC.
                IDisposable? awake = null;
                try
                {
                    awake = _keepAwake();
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // Treated like "could not be set" below.
                }
                if (awake is null) _console.WriteLine(CliStrings.SleepBlockFailed, ConsoleTone.Warning);
                try
                {
                    result = await service.ExecuteAsync(request, renderer, cancellation.Token).ConfigureAwait(false);
                }
                finally
                {
                    awake?.Dispose();
                }
            }
            renderer.Finish();
        }

        PrintResult(result);
        if (reportPath is not null) WriteReport(result, reportPath);
        return ExitCodeFor(result.Outcome);
    }

    /// <summary>True when the confirmation phrase of <paramref name="disk"/> identifies one device: it comes from a
    /// non-empty serial number, and no other enumerated disk has the same phrase or the same serial number.</summary>
    public static bool HasUnambiguousPhrase(DiskInfo disk, IReadOnlyList<DiskInfo> allDisks)
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentNullException.ThrowIfNull(allDisks);
        if (!disk.SerialNumber.Any(char.IsAsciiLetterOrDigit)) return false;
        string phrase = ConfirmationPhrase.For(disk);
        return !allDisks.Any(other => other.Index != disk.Index
            && (string.Equals(ConfirmationPhrase.For(other), phrase, StringComparison.Ordinal)
                || string.Equals(other.SerialNumber, disk.SerialNumber, StringComparison.Ordinal)));
    }

    /// <summary>Maps the erase outcome to the CLI exit code. Anything that is not a verified success is non-zero.</summary>
    public static int ExitCodeFor(EraseOutcome outcome) => outcome switch
    {
        EraseOutcome.Succeeded => ExitCodes.Success,
        EraseOutcome.Refused => ExitCodes.Refused,
        EraseOutcome.Canceled => ExitCodes.Canceled,
        _ => ExitCodes.Failed,
    };

    private void PrintPlan(ErasePlan plan, CliOptions options)
    {
        if (plan.Steps.Count > 0)
        {
            _console.WriteLine(CliStrings.PlanTitle);
            for (int i = 0; i < plan.Steps.Count; i++)
            {
                var step = plan.Steps[i];
                var details = new List<string>
                {
                    Strings.AvailabilityName(step.Capability.Availability),
                    Strings.SanitizationLevelName(step.Method.GetSanitizationLevel()),
                };
                if (step.Capability.EstimatedDuration is { } estimate) details.Add(CliStrings.PlanEstimate(Strings.FormatDuration(estimate)));
                _console.WriteLine($"  {i + 1}. {step.Method.GetDisplayName()} [{step.Method.GetId()}] - {string.Join(", ", details)}");
                if (step.Rationale.Length > 0) _console.WriteLine("     " + step.Rationale, ConsoleTone.Dim);
            }
        }

        if (plan.Skipped.Count > 0)
        {
            _console.WriteLine(CliStrings.PlanSkippedTitle);
            foreach (var group in plan.Skipped
                         .Select(s => (s.Method, Text: $"{Strings.AvailabilityName(s.Availability)}. {ReasonText(s)}".Trim()))
                         .GroupBy(x => x.Text))
                _console.WriteLine($"  - {string.Join(", ", group.Select(x => x.Method.GetId()))}: {group.Key}", ConsoleTone.Dim);
        }

        bool overwritePlanned = plan.Steps.Any(s => s.Method == EraseMethod.Overwrite);
        bool firmwarePlanned = plan.Steps.Any(s => s.Method.IsFirmware());
        var verify = options.Verify ?? VerifyMode.Sample;
        if (overwritePlanned)
        {
            var passes = options.Passes ?? [OverwritePattern.Zeros];
            _console.WriteLine(CliStrings.OverwriteSettingsTitle);
            _console.WriteLine("  " + CliStrings.OverwriteSettings(
                string.Join(" > ", passes.Select(Strings.PatternName)), Strings.VerifyModeName(verify), YesNo(!options.NoTrim)));
        }
        if (firmwarePlanned) _console.WriteLine(CliStrings.FirmwareVerifySetting(Strings.VerifyModeName(verify)));

        var warnings = plan.Warnings.ToList();
        if (options.ForceDismount) warnings.Add(CliStrings.ForceDismountNotice);
        if (warnings.Count > 0)
        {
            _console.WriteLine(CliStrings.WarningsTitle);
            foreach (string warning in warnings) _console.WriteLine("  ! " + warning, ConsoleTone.Warning);
        }
    }

    private void PrintWarningBox(DiskInfo disk, ErasePlan plan)
    {
        var lines = new List<string>
        {
            CliStrings.BoxTitle,
            "",
            disk.DisplayName,
            $"{Strings.ReportSerial}: {Dashed(disk.SerialNumber)}",
            "",
            CliStrings.BoxVolumes,
        };
        lines.AddRange(VolumeLines(disk).Select(l => "  " + l));
        lines.Add("");
        lines.Add(CliStrings.BoxMethod(string.Join(" > ", plan.Steps.Select(s => s.Method.GetDisplayName()))));
        if (plan.Steps.Any(s => s.Method.IsFirmware())) lines.Add(CliStrings.BoxFirmwareNoCancel);

        foreach (string line in TextLayout.Box(lines, Math.Min(_console.Width - 1, 100)))
            _console.WriteLine(line, ConsoleTone.Danger);
    }

    private void PrintResult(EraseResult result)
    {
        var tone = result.Outcome switch
        {
            EraseOutcome.Succeeded => ConsoleTone.Success,
            EraseOutcome.Canceled => ConsoleTone.Warning,
            _ => ConsoleTone.Danger,
        };
        _console.WriteLine();
        _console.WriteLine(CliStrings.ResultHeader(Strings.OutcomeName(result.Outcome)), tone);
        if (result.Message.Length > 0) _console.WriteLine(result.Message, tone);

        if (result.Success && result.MethodUsed is { } used)
            _console.WriteLine(CliStrings.ResultMethod(used.GetDisplayName(), Strings.SanitizationLevelName(result.SanitizationLevel)));
        if (result.Attempts.Count > 0)
            _console.WriteLine(CliStrings.ResultVerification(Strings.VerificationName(result.Verification), Strings.TrimName(result.Trim)));
        _console.WriteLine(CliStrings.ResultDuration(Strings.FormatDuration(result.Duration)));

        if (result.Attempts.Count > 0)
        {
            _console.WriteLine(CliStrings.ResultAttemptsTitle);
            for (int i = 0; i < result.Attempts.Count; i++)
            {
                var attempt = result.Attempts[i];
                string line = $"  {i + 1}. {attempt.Method.GetDisplayName()}: {Strings.AttemptOutcomeName(attempt.Outcome)}";
                if (attempt.FailureMessage.Length > 0) line += " - " + attempt.FailureMessage;
                if (attempt.Status is { } status && status.ToString().Length > 0) line += $" ({status})";
                _console.WriteLine(line, attempt.Outcome == AttemptOutcome.Succeeded ? ConsoleTone.Success : ConsoleTone.Warning);
            }
        }

        if (!result.Success)
        {
            if (result.DeviceStateChanged) _console.WriteLine(CliStrings.ResultStateChanged, ConsoleTone.Danger);

            // Surface the raw Win32 / device codes of everything that went wrong.
            var problems = result.Log.Where(e => e.Level != EraseLogLevel.Info).ToArray();
            if (problems.Length > 0)
            {
                _console.WriteLine(CliStrings.ResultProblemsTitle);
                foreach (var entry in problems.TakeLast(20)) _console.WriteLine("  - " + LogLine(entry), ConsoleTone.Warning);
            }
        }

        if (result.CriticalWarnings.Count > 0)
        {
            _console.WriteLine();
            var lines = new List<string> { CliStrings.CriticalWarningsTitle };
            lines.AddRange(result.CriticalWarnings.Select(w => "- " + w));
            foreach (string line in TextLayout.Box(lines, Math.Min(_console.Width - 1, 100)))
                _console.WriteLine(line, ConsoleTone.Danger);
        }
    }

    private void WriteReport(EraseResult result, string path)
    {
        var writer = new EraseReportWriter();
        var format = IsJsonPath(path) ? ReportFormat.Json : ReportFormat.Text;
        try
        {
            writer.Write(result, format, path);
            _console.WriteLine(CliStrings.ReportSaved(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            // The report must not be lost just because the file could not be written.
            _console.WriteErrorLine(CliStrings.ReportSaveFailed(path, ex.Message));
            _console.WriteLine(writer.Format(result, format));
        }
    }

    public static bool IsJsonPath(string path) => path.EndsWith(".json", StringComparison.OrdinalIgnoreCase);

    private static bool TryResolveReportPath(string path, DiskInfo disk, out string? fullPath, out string? error)
    {
        fullPath = null;
        error = null;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or IOException)
        {
            error = CliStrings.ReportPathInvalid(path, ex.Message);
            return false;
        }

        if (IsPathOnDisk(fullPath, disk))
        {
            error = CliStrings.ReportOnTargetDisk(fullPath);
            return false;
        }
        string? directory = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory) || Directory.Exists(fullPath))
        {
            error = CliStrings.ReportDirectoryMissing(directory ?? fullPath);
            return false;
        }
        return true;
    }

    /// <summary>True when <paramref name="fullPath"/> lies on a volume of <paramref name="disk"/> (any mount point,
    /// drive letter or volume GUID path of the disk is a prefix of the path).</summary>
    public static bool IsPathOnDisk(string fullPath, DiskInfo disk)
    {
        ArgumentNullException.ThrowIfNull(fullPath);
        ArgumentNullException.ThrowIfNull(disk);
        string normalized = fullPath.Replace('/', '\\');
        foreach (var volume in disk.Volumes)
        {
            foreach (string root in volume.MountPoints.Append(volume.VolumeGuidPath))
            {
                if (string.IsNullOrWhiteSpace(root)) continue;
                string prefix = root.Replace('/', '\\');
                if (!prefix.EndsWith('\\')) prefix += "\\";
                if (normalized.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return true;
                if (prefix.StartsWith(@"\\?\", StringComparison.Ordinal)
                    && normalized.StartsWith(@"\\.\" + prefix[4..], StringComparison.OrdinalIgnoreCase)) return true;
            }
        }
        return false;
    }

    // =================================================================================================================
    // interactive menu
    // =================================================================================================================

    private async Task<int> RunMenuAsync()
    {
        if (!_console.IsInputInteractive)
        {
            _console.WriteErrorLine(CliStrings.MenuNeedsConsole);
            _console.WriteErrorLine(CliStrings.UsageHint);
            return ExitCodes.Usage;
        }

        int exitCode;
        try
        {
            exitCode = await RunMenuCoreAsync().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is NotElevatedException or PlatformNotSupportedException)
        {
            // Started by double-click: keep the window open long enough to read the message.
            _console.WriteErrorLine(ex is NotElevatedException ? Strings.NotElevated : ex.Message);
            exitCode = ExitCodes.NotSupported;
        }
        _console.WriteLine();
        _console.Write(CliStrings.MenuPressEnter);
        _console.ReadLine();
        return exitCode;
    }

    private async Task<int> RunMenuCoreAsync()
    {
        _console.WriteLine(CliStrings.MenuTitle);
        _console.WriteLine(new string('=', TextLayout.DisplayWidth(CliStrings.MenuTitle)));
        var service = OpenService();

        while (true)
        {
            _console.WriteLine();
            var disks = service.GetDisks();
            PrintDiskTable(disks);
            _console.WriteLine();
            _console.Write(CliStrings.MenuPickDisk);
            string? input = _console.ReadLine()?.Trim();
            if (input is null || input.Equals("q", StringComparison.OrdinalIgnoreCase))
            {
                _console.WriteLine(CliStrings.MenuBye);
                return ExitCodes.Success;
            }
            if (input.Length == 0 || input.Equals("r", StringComparison.OrdinalIgnoreCase)) continue;
            if (!CliParser.TryParseDisk(input, out int index) || disks.FirstOrDefault(d => d.Index == index) is not { } disk)
            {
                _console.WriteLine(CliStrings.MenuInvalidChoice, ConsoleTone.Warning);
                continue;
            }
            if (disk.IsProtected)
            {
                _console.WriteLine(CliStrings.MenuDiskProtected(disk.ProtectedReason), ConsoleTone.Danger);
                continue;
            }

            _console.WriteLine();
            PrintDiskDetails(disk);
            _console.WriteLine();
            var capabilities = service.GetCapabilities(disk);
            var options = AskEraseOptions(disk, capabilities, out bool quit);
            if (quit)
            {
                _console.WriteLine(CliStrings.MenuBye);
                return ExitCodes.Success;
            }
            if (options is null) continue; // back to the disk list

            _console.WriteLine();
            return await RunEraseAsync(service, options, disk).ConfigureAwait(false);
        }
    }

    /// <summary>Asks for method, overwrite settings and report path. Returns null for "back".</summary>
    private CliOptions? AskEraseOptions(DiskInfo disk, EraseCapabilities capabilities, out bool quit)
    {
        quit = false;
        var selectable = capabilities.Methods.Where(m => m.IsSelectable).ToArray();
        var unavailable = capabilities.Methods.Where(m => !m.IsSelectable).ToArray();

        _console.WriteLine(CliStrings.CapabilitiesTitle);
        _console.WriteLine($"  0) {CliStrings.MenuMethodAuto}");
        for (int i = 0; i < selectable.Length; i++)
        {
            var m = selectable[i];
            string line = $"  {i + 1}) {m.Method.GetDisplayName()} - {Strings.AvailabilityName(m.Availability)}, {Strings.SanitizationLevelName(m.Method.GetSanitizationLevel())}";
            if (m.EstimatedDuration is { } estimate) line += ", " + CliStrings.PlanEstimate(Strings.FormatDuration(estimate));
            _console.WriteLine(line, m.Availability == MethodAvailability.Available ? ConsoleTone.Normal : ConsoleTone.Warning);
        }
        if (unavailable.Length > 0)
        {
            _console.WriteLine(CliStrings.MenuUnavailableTitle, ConsoleTone.Dim);
            foreach (var group in unavailable
                         .Select(m => (m.Method, Text: $"{Strings.AvailabilityName(m.Availability)}. {ReasonText(m)}".Trim()))
                         .GroupBy(x => x.Text))
                _console.WriteLine($"  - {string.Join(", ", group.Select(x => x.Method.GetDisplayName()))}: {group.Key}", ConsoleTone.Dim);
        }

        EraseMethod method;
        while (true)
        {
            _console.Write(CliStrings.MenuPickMethod);
            string? input = _console.ReadLine()?.Trim();
            if (input is null || input.Equals("q", StringComparison.OrdinalIgnoreCase))
            {
                quit = true;
                return null;
            }
            if (input.Equals("b", StringComparison.OrdinalIgnoreCase)) return null;
            if (int.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out int choice) && choice >= 0 && choice <= selectable.Length)
            {
                method = choice == 0 ? EraseMethod.Auto : selectable[choice - 1].Method;
                break;
            }
            _console.WriteLine(CliStrings.MenuInvalidChoice, ConsoleTone.Warning);
        }

        var options = new CliOptions { Command = CliCommandKind.Erase, DiskIndex = disk.Index, Method = method };

        if (method == EraseMethod.Auto)
        {
            _console.Write(CliStrings.MenuAskFallback);
            string? answer = _console.ReadLine()?.Trim();
            options = options with { AllowFallbackOverwrite = answer is not null && (answer.Equals("y", StringComparison.OrdinalIgnoreCase) || answer.Equals("yes", StringComparison.OrdinalIgnoreCase) || answer == "예") };
        }

        if (options.UsesOverwriteOptions)
        {
            while (true)
            {
                _console.Write(CliStrings.MenuPickPasses);
                string input = _console.ReadLine()?.Trim() ?? "";
                string spec = input switch { "" or "1" => "zeros", "2" => "random", "3" => "random,random,zeros", _ => input };
                if (CliParser.TryParsePasses(spec, out var passes, out string? error))
                {
                    options = options with { Passes = passes };
                    break;
                }
                _console.WriteLine(error!, ConsoleTone.Warning);
            }
        }

        while (true)
        {
            _console.Write(CliStrings.MenuPickVerify);
            string input = _console.ReadLine()?.Trim() ?? "";
            string spec = input switch { "" or "1" => "sample", "2" => "full", "3" => "none", _ => input };
            if (CliParser.TryParseVerify(spec, out var verify))
            {
                options = options with { Verify = verify };
                break;
            }
            _console.WriteLine(CliStrings.MenuInvalidChoice, ConsoleTone.Warning);
        }

        _console.Write(CliStrings.MenuAskReport);
        string report = _console.ReadLine()?.Trim().Trim('"') ?? "";
        if (report.Length > 0) options = options with { ReportPath = report };
        return options;
    }

    // =================================================================================================================
    // helpers
    // =================================================================================================================

    private static string ModelName(DiskInfo disk)
    {
        string name = string.Join(" ", new[] { disk.Vendor, disk.Model }.Where(s => !string.IsNullOrWhiteSpace(s)));
        return name.Length > 0 ? name : Strings.UnknownModel;
    }

    private static string MediaName(DiskInfo disk) => disk.IsSsd switch
    {
        true => CliStrings.Ssd,
        false => CliStrings.Hdd,
        _ => Strings.Unknown,
    };

    private static string Dashed(string? text) => string.IsNullOrWhiteSpace(text) ? CliStrings.Dash : text;

    private static string YesNo(bool value) => value ? Strings.Yes : Strings.No;

    private static string FreezeName(FreezeState state) => state switch
    {
        FreezeState.NotFrozen => CliStrings.FreezeNotFrozen,
        FreezeState.Frozen => CliStrings.FreezeFrozen,
        FreezeState.Unknown => Strings.Unknown,
        _ => CliStrings.Dash,
    };

    private static string LogLine(EraseLogEntry entry)
    {
        string text = entry.Message;
        if (entry.Status is { } status && status.ToString().Length > 0) text += $" ({status})";
        return text;
    }
}
