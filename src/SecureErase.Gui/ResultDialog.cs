using SecureErase.Core;

namespace SecureErase.Gui;

/// <summary>Shows the final <see cref="EraseResult"/>. "Success" is shown only when the result says so.</summary>
internal sealed class ResultDialog : Form
{
    private readonly EraseResult _result;
    private readonly EraseReportWriter _writer = new();

    public ResultDialog(EraseResult result)
    {
        _result = result;
        Ui.InitForm(this);
        SuspendLayout();

        Text = UiText.ResultTitle;
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = false;
        ClientSize = new Size(900, 640);
        MinimumSize = new Size(640, 460);

        // The only path to the green "completed" header is EraseResult.Success.
        (string title, Color color) = result.Success
            ? (UiText.ResultSuccess, Ui.SuccessColor)
            : result.Outcome switch
            {
                EraseOutcome.Canceled => (UiText.ResultCanceled, Ui.CautionColor),
                EraseOutcome.Refused => (UiText.ResultRefused, Ui.CautionColor),
                _ => (UiText.ResultFailed, Ui.DangerColor),
            };

        var root = Ui.Table(1, 5);
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // header
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // message
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // critical warnings
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));  // tabs
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // buttons

        var header = new TableLayoutPanel
        {
            ColumnCount = 1,
            RowCount = 2,
            Dock = DockStyle.Fill,
            AutoSize = true,
            BackColor = color,
            Padding = new Padding(12, 10, 12, 10),
            Margin = Padding.Empty,
        };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        var titleLabel = Ui.Wrapping(title);
        titleLabel.ForeColor = Color.White;
        titleLabel.Font = new Font(Control.DefaultFont.FontFamily, 15F, FontStyle.Bold);
        header.Controls.Add(titleLabel, 0, 0);
        string subtitle = result.Disk?.DisplayName ?? Strings.DiskNotFound;
        if (result.Success && result.MethodUsed is { } used)
            subtitle += $"\r\n{Strings.ReportMethodUsed}: {used.GetDisplayName()} / {Strings.ReportSanitizationLevel}: {Strings.SanitizationLevelName(result.SanitizationLevel)}";
        else if (!result.Success)
            subtitle += $"\r\n{UiText.ResultNotErasedNote}";
        var subLabel = Ui.Wrapping(subtitle);
        subLabel.ForeColor = Color.White;
        header.Controls.Add(subLabel, 0, 1);
        root.Controls.Add(header, 0, 0);

        string message = result.Message;
        if (message.Length == 0 && result.Refusal is { } refusal) message = refusal.Message;
        if (message.Length == 0) message = Strings.OutcomeName(result.Outcome);
        string facts = string.Join("    ",
            $"{Strings.ReportVerification}: {Strings.VerificationName(result.Verification)}",
            $"{Strings.ReportTrim}: {Strings.TrimName(result.Trim)}",
            $"{Strings.ReportDuration}: {Strings.FormatDuration(result.Duration)}",
            $"{Strings.ReportStateChanged}: {(result.DeviceStateChanged ? Strings.Yes : Strings.No)}");
        var messageLabel = Ui.Wrapping(message + "\r\n" + facts);
        messageLabel.Margin = new Padding(12, 8, 12, 6);
        root.Controls.Add(messageLabel, 0, 1);

        if (result.CriticalWarnings.Count > 0)
        {
            var warnGroup = new GroupBox
            {
                Text = UiText.ResultCriticalHeader,
                ForeColor = Ui.DangerColor,
                Dock = DockStyle.Fill,
                Margin = new Padding(10, 2, 10, 6),
                Padding = new Padding(6),
                MinimumSize = new Size(0, 110),
                Height = 110,
            };
            // A text box (not a label) so values such as a leftover ATA password can be selected and copied.
            var warnBox = Ui.ReadOnlyBox(string.Join("\r\n", result.CriticalWarnings.Select(w => "! " + w)));
            warnBox.ForeColor = Ui.DangerColor;
            warnBox.Font = new Font(Control.DefaultFont, FontStyle.Bold);
            warnGroup.Controls.Add(warnBox);
            root.Controls.Add(warnGroup, 0, 2);
        }

        var tabs = new TabControl { Dock = DockStyle.Fill, Margin = new Padding(10, 4, 10, 4) };
        var logPage = new TabPage(UiText.TabLog) { Padding = new Padding(4) };
        logPage.Controls.Add(BuildLogList(result));
        var reportPage = new TabPage(UiText.TabReport) { Padding = new Padding(4) };
        var reportBox = Ui.ReadOnlyBox(RenderTextReport());
        reportBox.ScrollBars = ScrollBars.Both;
        reportBox.WordWrap = false;
        reportPage.Controls.Add(reportBox);
        tabs.TabPages.Add(logPage);
        tabs.TabPages.Add(reportPage);
        root.Controls.Add(tabs, 0, 3);

        var buttons = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.RightToLeft,
            Dock = DockStyle.Fill,
            AutoSize = true,
            Margin = new Padding(6),
        };
        var close = Ui.Button(UiText.Close);
        close.DialogResult = DialogResult.OK;
        var saveJson = Ui.Button(UiText.SaveJson);
        var saveText = Ui.Button(UiText.SaveText);
        buttons.Controls.Add(close);
        buttons.Controls.Add(saveJson);
        buttons.Controls.Add(saveText);
        root.Controls.Add(buttons, 0, 4);

        Controls.Add(root);
        AcceptButton = close;
        CancelButton = close;

        saveText.Click += (_, _) => SaveReport(ReportFormat.Text);
        saveJson.Click += (_, _) => SaveReport(ReportFormat.Json);

        ResumeLayout(false);
        PerformLayout();
        Shown += (_, _) =>
        {
            reportBox.Select(0, 0);
            close.Focus();
        };
    }

    private static ListView BuildLogList(EraseResult result)
    {
        var list = Ui.List(UiText.ColTime, UiText.ColLevelLog, UiText.ColStep, UiText.ColMethod, UiText.ColMessage, UiText.ColCodes);
        list.BeginUpdate();
        foreach (var entry in result.Log)
        {
            string codes = entry.Status?.ToString() ?? "";
            var item = new ListViewItem(entry.Timestamp.ToLocalTime().ToString("HH:mm:ss"))
            {
                ToolTipText = codes.Length > 0 ? $"{entry.Message}\r\n{codes}" : entry.Message,
            };
            item.SubItems.Add(entry.Level switch
            {
                EraseLogLevel.Warning => UiText.LevelWarning,
                EraseLogLevel.Error => UiText.LevelError,
                _ => UiText.LevelInfo,
            });
            item.SubItems.Add(entry.Step);
            item.SubItems.Add(entry.Method is { } m ? m.GetDisplayName() : "");
            item.SubItems.Add(entry.Message);
            item.SubItems.Add(codes);
            if (entry.Level == EraseLogLevel.Error) item.ForeColor = Ui.DangerColor;
            else if (entry.Level == EraseLogLevel.Warning) item.ForeColor = Ui.CautionColor;
            list.Items.Add(item);
        }
        Ui.FitColumns(list);
        list.EndUpdate();
        return list;
    }

    private string RenderTextReport()
    {
        try
        {
            return _writer.Format(_result, ReportFormat.Text).ReplaceLineEndings("\r\n");
        }
        catch (Exception ex)
        {
            return UiText.ReportRenderFailed(Ui.Describe(ex));
        }
    }

    private void SaveReport(ReportFormat format)
    {
        bool json = format == ReportFormat.Json;
        using var dialog = new SaveFileDialog
        {
            Filter = json ? UiText.SaveFilterJson : UiText.SaveFilterText,
            DefaultExt = json ? "json" : "txt",
            AddExtension = true,
            OverwritePrompt = true,
            FileName = $"SecureErase-report-{_result.FinishedAt.ToLocalTime():yyyyMMdd-HHmmss}.{(json ? "json" : "txt")}",
        };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;

        string path = dialog.FileName;
        if (IsOnTargetDisk(path))
        {
            Ui.Warn(this, UiText.ReportOnErasedDisk);
            return;
        }

        try
        {
            _writer.Write(_result, format, path);
            Ui.Info(this, UiText.ReportSaved(path));
        }
        catch (Exception ex)
        {
            Ui.Error(this, UiText.ReportSaveFailed(Ui.Describe(ex)));
        }
    }

    /// <summary>True when <paramref name="path"/> is on a drive letter of the disk that was just erased or modified.</summary>
    private bool IsOnTargetDisk(string path)
    {
        if (_result.Disk is not { } disk) return false;
        // When nothing was touched (refused / not attempted) the volumes are intact and may hold the report.
        if (!_result.Success && !_result.DeviceStateChanged) return false;
        try
        {
            string? root = Path.GetPathRoot(Path.GetFullPath(path));
            if (root is null || root.Length < 2 || root[1] != ':') return false;
            string letter = root[..2].ToUpperInvariant();
            return disk.DriveLetters.Contains(letter);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException)
        {
            return false;
        }
    }
}
