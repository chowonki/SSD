using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Unicode;

namespace SecureErase.Core;

/// <summary>Renders an <see cref="EraseResult"/> as a Korean text report or as JSON.</summary>
public sealed class EraseReportWriter : IEraseReportWriter
{
    /// <summary>Version of the JSON report layout.</summary>
    public const int ReportVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.Create(UnicodeRanges.All),
        Converters = { new JsonStringEnumConverter() },
    };

    private sealed record JsonReport(string Product, int ReportVersion, bool Success, int ExitCode, EraseResult Result);

    public string Format(EraseResult result, ReportFormat format)
    {
        ArgumentNullException.ThrowIfNull(result);
        return format switch
        {
            ReportFormat.Json => JsonSerializer.Serialize(
                new JsonReport(Strings.ProductName, ReportVersion, result.Success, result.ExitCode, result), JsonOptions),
            ReportFormat.Text => FormatText(result),
            _ => throw new ArgumentOutOfRangeException(nameof(format)),
        };
    }

    public void Write(EraseResult result, ReportFormat format, string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        string content = Format(result, format);
        // Text gets a BOM so that every Windows editor shows the Korean text correctly; JSON must not have one.
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: format == ReportFormat.Text));
    }

    private static string FormatText(EraseResult r)
    {
        var sb = new StringBuilder();
        void Line(string label, string value) => sb.Append(label).Append(": ").AppendLine(value);
        static string Time(DateTimeOffset t) => t.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

        sb.AppendLine(Strings.ReportTitle);
        sb.AppendLine(new string('=', 60));
        Line(Strings.ReportResult, Strings.OutcomeName(r.Outcome));
        if (!string.IsNullOrEmpty(r.Message)) Line(Strings.ReportSummary, r.Message);
        if (!r.Success) sb.AppendLine(Strings.ReportNotErasedNotice);
        sb.AppendLine();

        sb.AppendLine(Strings.ReportSectionDisk);
        if (r.Disk is { } d)
        {
            Line(Strings.ReportDisk, d.DisplayName);
            Line(Strings.ReportModel, Fallback(string.Join(" ", new[] { d.Vendor, d.Model }.Where(s => s.Length > 0))));
            Line(Strings.ReportSerial, Fallback(d.SerialNumber));
            Line(Strings.ReportFirmware, Fallback(d.FirmwareRevision));
            Line(Strings.ReportSize, $"{Strings.FormatSize(d.SizeBytes)} ({d.SizeBytes.ToString("N0", CultureInfo.InvariantCulture)} bytes)");
            Line(Strings.ReportBus, d.BusType.ToString());
            Line(Strings.ReportSectorSize, $"{d.LogicalSectorSize} / {d.PhysicalSectorSize}");
        }
        else
        {
            sb.AppendLine(Strings.DiskNotFound);
        }
        sb.AppendLine();

        sb.AppendLine(Strings.ReportSectionOperation);
        Line(Strings.ReportRequestedMethod, r.RequestedMethod.GetDisplayName());
        Line(Strings.ReportMethodUsed, r.MethodUsed is { } used ? used.GetDisplayName() : "-");
        Line(Strings.ReportSanitizationLevel, Strings.SanitizationLevelName(r.SanitizationLevel));
        Line(Strings.ReportVerification, Strings.VerificationName(r.Verification));
        Line(Strings.ReportTrim, Strings.TrimName(r.Trim));
        Line(Strings.ReportStarted, Time(r.StartedAt));
        Line(Strings.ReportFinished, Time(r.FinishedAt));
        Line(Strings.ReportDuration, Strings.FormatDuration(r.Duration));
        Line(Strings.ReportStateChanged, r.DeviceStateChanged ? Strings.Yes : Strings.No);
        sb.AppendLine();

        if (r.CriticalWarnings.Count > 0)
        {
            sb.AppendLine(Strings.ReportSectionWarnings);
            foreach (string warning in r.CriticalWarnings) sb.Append("  ! ").AppendLine(warning);
            sb.AppendLine();
        }

        sb.AppendLine(Strings.ReportSectionAttempts);
        if (r.Attempts.Count == 0) sb.AppendLine("  -");
        for (int i = 0; i < r.Attempts.Count; i++)
        {
            var a = r.Attempts[i];
            sb.AppendLine($"  {i + 1}. {a.Method.GetDisplayName()} — {Strings.AttemptOutcomeName(a.Outcome)}");
            if (a.FailureMessage.Length > 0) sb.AppendLine($"     {a.FailureMessage}");
            if (a.Status is { } status && status.ToString().Length > 0) sb.AppendLine($"     {Strings.ReportStatusCodes}: {status}");
            if (a.Method == EraseMethod.Overwrite)
            {
                sb.AppendLine($"     {Strings.ReportPasses}: {a.PassesCompleted}, {Strings.ReportBytesWritten}: {a.BytesWritten.ToString("N0", CultureInfo.InvariantCulture)}");
                sb.AppendLine($"     {Strings.ReportVerification}: {Strings.VerificationName(a.Verification)}, {Strings.ReportTrim}: {Strings.TrimName(a.Trim)}");
            }
            else if (a.Verification != VerificationOutcome.NotRequested)
            {
                sb.AppendLine($"     {Strings.ReportVerification}: {Strings.VerificationName(a.Verification)}");
            }
            if (a.UnwrittenRanges.Count > 0)
            {
                sb.AppendLine($"     {Strings.ReportUnwrittenRanges}: {a.UnwrittenRanges.Count}");
                foreach (var range in a.UnwrittenRanges.Take(20))
                    sb.AppendLine($"       offset {range.Offset.ToString(CultureInfo.InvariantCulture)}, length {range.Length.ToString(CultureInfo.InvariantCulture)}, Win32 {range.Win32Error}");
                if (a.UnwrittenRanges.Count > 20) sb.AppendLine("       ...");
            }
        }
        sb.AppendLine();

        sb.AppendLine(Strings.ReportSectionLog);
        foreach (var entry in r.Log)
        {
            string level = entry.Level switch { EraseLogLevel.Error => "E", EraseLogLevel.Warning => "W", _ => "I" };
            sb.Append("  ").Append(entry.Timestamp.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture)).Append(' ').Append(level)
              .Append(" [").Append(entry.Step).Append("] ").Append(entry.Message);
            string codes = entry.Status?.ToString() ?? "";
            if (codes.Length > 0) sb.Append(" (").Append(codes).Append(')');
            sb.AppendLine();
        }
        return sb.ToString();
    }

    private static string Fallback(string value) => string.IsNullOrWhiteSpace(value) ? Strings.Unknown : value;
}
