using System.Globalization;
using SecureErase.Core;

namespace SecureErase.Cli;

/// <summary>Top-level command selected by the command line.</summary>
public enum CliCommandKind
{
    /// <summary>No arguments: interactive menu.</summary>
    Menu = 0,
    Help,
    Version,
    List,
    Info,
    Erase,
}

/// <summary>The parsed command line. Immutable; produced only by <see cref="CliParser"/> (or the interactive menu).</summary>
public sealed record CliOptions
{
    public CliCommandKind Command { get; init; }

    /// <summary><c>list --json</c>.</summary>
    public bool Json { get; init; }

    /// <summary>Physical drive number for <c>info</c> / <c>erase</c>.</summary>
    public int DiskIndex { get; init; } = -1;

    /// <summary><c>--method</c> (required for <c>erase</c>).</summary>
    public EraseMethod Method { get; init; } = EraseMethod.Auto;

    /// <summary><c>--passes</c>; null when not given (engine default: one pass of zeros).</summary>
    public IReadOnlyList<OverwritePattern>? Passes { get; init; }

    /// <summary><c>--verify</c>; null when not given (default: sample).</summary>
    public VerifyMode? Verify { get; init; }

    /// <summary><c>--no-trim</c>.</summary>
    public bool NoTrim { get; init; }

    /// <summary><c>--allow-fallback-overwrite</c> (only meaningful with <c>--method auto</c>).</summary>
    public bool AllowFallbackOverwrite { get; init; }

    /// <summary><c>--dry-run</c>: show the plan, change nothing.</summary>
    public bool DryRun { get; init; }

    /// <summary><c>--yes</c>: non-interactive; requires <see cref="Confirm"/>.</summary>
    public bool Yes { get; init; }

    /// <summary><c>--confirm &lt;phrase&gt;</c>.</summary>
    public string? Confirm { get; init; }

    /// <summary><c>--report &lt;path&gt;</c> (<c>.json</c> extension selects JSON, anything else Korean text).</summary>
    public string? ReportPath { get; init; }

    /// <summary><c>--force-dismount</c>: dismount volumes that cannot be locked (files in use).</summary>
    public bool ForceDismount { get; init; }

    /// <summary>True when overwrite options are relevant for this request (explicit overwrite, or auto with fallback).</summary>
    public bool UsesOverwriteOptions =>
        Method == EraseMethod.Overwrite || (Method == EraseMethod.Auto && AllowFallbackOverwrite);

    /// <summary>
    /// Builds the Core request for <paramref name="disk"/>. <c>--verify</c> applies to both the overwrite verification
    /// and the read-back check after a firmware erase. Overwrite fallback is OFF unless explicitly allowed.
    /// </summary>
    public EraseRequest BuildRequest(DiskInfo disk, string confirmationToken)
    {
        ArgumentNullException.ThrowIfNull(disk);
        var verify = Verify ?? VerifyMode.Sample;
        return EraseRequest.For(disk, Method, confirmationToken) with
        {
            Overwrite = new OverwriteOptions
            {
                Passes = Passes ?? [OverwritePattern.Zeros],
                Verify = verify,
                TrimAfter = !NoTrim,
            },
            FirmwareVerify = verify,
            AllowOverwriteFallback = Method == EraseMethod.Auto && AllowFallbackOverwrite,
            ForceDismount = ForceDismount,
        };
    }
}

/// <summary>Result of parsing: either <see cref="Options"/> or a Korean <see cref="Error"/> (usage error).</summary>
public sealed record CliParseResult
{
    public CliOptions? Options { get; private init; }
    public string? Error { get; private init; }
    public bool IsValid => Options is not null;

    public static CliParseResult Ok(CliOptions options) => new() { Options = options };
    public static CliParseResult Fail(string error) => new() { Error = error };
}

/// <summary>
/// Command-line parser. Pure (no console, no I/O) so it can be unit tested. Strict: unknown options, duplicated
/// options, options that do not apply to the chosen command/method and missing values are all usage errors, because
/// a silently ignored option on a destructive command is dangerous.
/// </summary>
public static class CliParser
{
    private static readonly string[] ListOptions = ["--json"];
    private static readonly string[] InfoOptions = [];
    private static readonly string[] EraseOptions =
    [
        "--method", "--passes", "--verify", "--no-trim", "--allow-fallback-overwrite", "--dry-run", "--yes", "--confirm",
        "--report", "--force-dismount",
    ];
    private static readonly string[] ValueOptions = ["--method", "--passes", "--verify", "--confirm", "--report"];

    public static CliParseResult Parse(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Count == 0) return CliParseResult.Ok(new CliOptions { Command = CliCommandKind.Menu });

        string first = args[0].Trim().ToLowerInvariant();
        if (first is "help" or "--help" or "-h" or "-?" or "/?") return CliParseResult.Ok(new CliOptions { Command = CliCommandKind.Help });
        if (first is "version" or "--version") return CliParseResult.Ok(new CliOptions { Command = CliCommandKind.Version });

        CliCommandKind command;
        string[] allowed;
        switch (first)
        {
            case "list": command = CliCommandKind.List; allowed = ListOptions; break;
            case "info": command = CliCommandKind.Info; allowed = InfoOptions; break;
            case "erase": command = CliCommandKind.Erase; allowed = EraseOptions; break;
            default: return CliParseResult.Fail(CliStrings.UnknownCommand(args[0]));
        }

        var values = new Dictionary<string, string?>(StringComparer.Ordinal);
        var positionals = new List<string>();
        for (int i = 1; i < args.Count; i++)
        {
            string arg = args[i];
            if (arg is "--help" or "-h" or "-?" or "/?") return CliParseResult.Ok(new CliOptions { Command = CliCommandKind.Help });
            if (!arg.StartsWith("--", StringComparison.Ordinal))
            {
                if (arg.StartsWith('-') && arg.Length > 1 && !int.TryParse(arg, NumberStyles.Integer, CultureInfo.InvariantCulture, out _))
                    return CliParseResult.Fail(CliStrings.UnknownOption(arg));
                positionals.Add(arg);
                continue;
            }

            string name = arg;
            string? inlineValue = null;
            int eq = arg.IndexOf('=');
            if (eq >= 0)
            {
                name = arg[..eq];
                inlineValue = arg[(eq + 1)..];
            }
            name = name.ToLowerInvariant();

            if (!EraseOptions.Contains(name) && !ListOptions.Contains(name)) return CliParseResult.Fail(CliStrings.UnknownOption(arg));
            if (!allowed.Contains(name)) return CliParseResult.Fail(CliStrings.OptionNotForCommand(name, first));
            if (values.ContainsKey(name)) return CliParseResult.Fail(CliStrings.DuplicateOption(name));

            if (ValueOptions.Contains(name))
            {
                string? value = inlineValue;
                if (value is null)
                {
                    if (i + 1 >= args.Count || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                        return CliParseResult.Fail(CliStrings.MissingValue(name));
                    value = args[++i];
                }
                if (string.IsNullOrWhiteSpace(value)) return CliParseResult.Fail(CliStrings.MissingValue(name));
                values[name] = value;
            }
            else
            {
                if (inlineValue is not null) return CliParseResult.Fail(CliStrings.UnexpectedValue(name));
                values[name] = null;
            }
        }

        var options = new CliOptions { Command = command };
        switch (command)
        {
            case CliCommandKind.List:
                if (positionals.Count > 0) return CliParseResult.Fail(CliStrings.UnexpectedArgument(positionals[0]));
                return CliParseResult.Ok(options with { Json = values.ContainsKey("--json") });

            case CliCommandKind.Info:
            {
                if (!TryGetDisk(positionals, out int disk, out string? error)) return CliParseResult.Fail(error!);
                return CliParseResult.Ok(options with { DiskIndex = disk });
            }

            default:
                return ParseErase(options, positionals, values);
        }
    }

    private static CliParseResult ParseErase(CliOptions options, List<string> positionals, Dictionary<string, string?> values)
    {
        if (!TryGetDisk(positionals, out int disk, out string? error)) return CliParseResult.Fail(error!);

        if (!values.TryGetValue("--method", out string? methodText)) return CliParseResult.Fail(CliStrings.MethodRequired);
        if (!EraseMethods.TryParseId(methodText, out var method)) return CliParseResult.Fail(CliStrings.UnknownMethod(methodText!));

        IReadOnlyList<OverwritePattern>? passes = null;
        if (values.TryGetValue("--passes", out string? passesText) && !TryParsePasses(passesText!, out passes, out error))
            return CliParseResult.Fail(error!);

        VerifyMode? verify = null;
        if (values.TryGetValue("--verify", out string? verifyText))
        {
            if (!TryParseVerify(verifyText!, out var mode)) return CliParseResult.Fail(CliStrings.UnknownVerify(verifyText!));
            verify = mode;
        }

        options = options with
        {
            DiskIndex = disk,
            Method = method,
            Passes = passes,
            Verify = verify,
            NoTrim = values.ContainsKey("--no-trim"),
            AllowFallbackOverwrite = values.ContainsKey("--allow-fallback-overwrite"),
            DryRun = values.ContainsKey("--dry-run"),
            Yes = values.ContainsKey("--yes"),
            Confirm = values.TryGetValue("--confirm", out string? confirm) ? confirm!.Trim() : null,
            ReportPath = values.TryGetValue("--report", out string? report) ? report!.Trim() : null,
            ForceDismount = values.ContainsKey("--force-dismount"),
        };

        if (options.AllowFallbackOverwrite && method != EraseMethod.Auto) return CliParseResult.Fail(CliStrings.FallbackOnlyWithAuto);
        if (!options.UsesOverwriteOptions)
        {
            if (options.Passes is not null) return CliParseResult.Fail(CliStrings.OverwriteOptionNotApplicable("--passes"));
            if (options.NoTrim) return CliParseResult.Fail(CliStrings.OverwriteOptionNotApplicable("--no-trim"));
        }
        if (options.Yes && options.Confirm is null) return CliParseResult.Fail(CliStrings.YesRequiresConfirm);
        if (!options.Yes && options.Confirm is not null) return CliParseResult.Fail(CliStrings.ConfirmRequiresYes);

        return CliParseResult.Ok(options);
    }

    private static bool TryGetDisk(List<string> positionals, out int disk, out string? error)
    {
        disk = -1;
        error = null;
        if (positionals.Count == 0)
        {
            error = CliStrings.DiskRequired;
            return false;
        }
        if (positionals.Count > 1)
        {
            error = CliStrings.UnexpectedArgument(positionals[1]);
            return false;
        }
        if (!TryParseDisk(positionals[0], out disk))
        {
            error = CliStrings.InvalidDisk(positionals[0]);
            return false;
        }
        return true;
    }

    /// <summary>Accepts <c>1</c>, <c>disk1</c>, <c>PhysicalDrive1</c> and <c>\\.\PhysicalDrive1</c> (case-insensitive).
    /// Drive letters are deliberately NOT accepted: the target is always a whole physical disk.</summary>
    public static bool TryParseDisk(string? text, out int index)
    {
        index = -1;
        if (string.IsNullOrWhiteSpace(text)) return false;
        string s = text.Trim();
        foreach (string prefix in new[] { @"\\.\PhysicalDrive", "PhysicalDrive", "disk" })
        {
            if (s.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                s = s[prefix.Length..];
                break;
            }
        }
        if (s.Length == 0 || s.Length > 4 || !s.All(char.IsAsciiDigit)) return false;
        index = int.Parse(s, CultureInfo.InvariantCulture);
        return true;
    }

    /// <summary>Parses a comma-separated pass list such as <c>zeros</c>, <c>random,random,zeros</c> or <c>random*3,zeros</c>.</summary>
    public static bool TryParsePasses(string text, out IReadOnlyList<OverwritePattern>? passes, out string? error)
    {
        passes = null;
        error = null;
        var list = new List<OverwritePattern>();
        foreach (string raw in (text ?? "").Split(','))
        {
            string token = raw.Trim().ToLowerInvariant();
            int repeat = 1;
            int star = token.IndexOf('*');
            if (star >= 0)
            {
                string count = token[(star + 1)..].Trim();
                if (count.Length is 0 or > 2 || !count.All(char.IsAsciiDigit) || (repeat = int.Parse(count, CultureInfo.InvariantCulture)) < 1)
                {
                    error = CliStrings.InvalidPasses(raw.Trim());
                    return false;
                }
                token = token[..star].Trim();
            }

            OverwritePattern pattern;
            switch (token)
            {
                case "zeros" or "zero": pattern = OverwritePattern.Zeros; break;
                case "ones" or "one": pattern = OverwritePattern.Ones; break;
                case "random" or "rand": pattern = OverwritePattern.Random; break;
                default:
                    error = CliStrings.InvalidPasses(raw.Trim());
                    return false;
            }
            for (int n = 0; n < repeat; n++) list.Add(pattern);
            if (list.Count > OverwriteOptions.MaxPasses)
            {
                error = CliStrings.TooManyPasses(OverwriteOptions.MaxPasses);
                return false;
            }
        }
        passes = list;
        return true;
    }

    public static bool TryParseVerify(string text, out VerifyMode mode)
    {
        switch ((text ?? "").Trim().ToLowerInvariant())
        {
            case "none": mode = VerifyMode.None; return true;
            case "sample": mode = VerifyMode.Sample; return true;
            case "full": mode = VerifyMode.Full; return true;
            default: mode = VerifyMode.Sample; return false;
        }
    }
}
