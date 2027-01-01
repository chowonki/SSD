using System.Text;
using SecureErase.Core;

namespace SecureErase.Gui;

/// <summary>
/// Last stop before destruction: shows exactly what will be destroyed and requires the user to type the
/// confirmation phrase. The start button stays disabled until the phrase matches AND a short countdown elapsed.
/// </summary>
internal sealed class ConfirmDialog : Form
{
    private const int CountdownSeconds = 5;

    private readonly DiskInfo _disk;
    private readonly TextBox _input;
    private readonly Label _matchLabel;
    private readonly Button _goButton;
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 1000 };
    private int _remaining = CountdownSeconds;

    /// <summary>The phrase as typed by the user (valid when the dialog result is OK).</summary>
    public string TypedPhrase => _input.Text;

    public ConfirmDialog(ErasePlan plan, EraseRequest request, string phrase)
    {
        _disk = plan.Disk;
        Ui.InitForm(this);
        SuspendLayout();

        Text = UiText.ConfirmTitle;
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.Sizable;
        MinimizeBox = false;
        MaximizeBox = false;
        ClientSize = new Size(760, 640);
        MinimumSize = new Size(600, 480);

        var root = Ui.Table(1, 7);
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));       // banner
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));   // details
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));       // prompt
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));       // input
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));       // match hint
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));       // buttons
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 4));

        var banner = new TableLayoutPanel
        {
            ColumnCount = 1,
            RowCount = 2,
            Dock = DockStyle.Fill,
            AutoSize = true,
            BackColor = Ui.DangerColor,
            Padding = new Padding(12, 10, 12, 10),
            Margin = Padding.Empty,
        };
        banner.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        var bannerTitle = Ui.Wrapping(UiText.ConfirmBanner);
        bannerTitle.ForeColor = Color.White;
        bannerTitle.Font = new Font(Control.DefaultFont.FontFamily, 15F, FontStyle.Bold);
        var bannerSub = Ui.Wrapping(UiText.ConfirmSubBanner);
        bannerSub.ForeColor = Color.White;
        banner.Controls.Add(bannerTitle, 0, 0);
        banner.Controls.Add(bannerSub, 0, 1);
        root.Controls.Add(banner, 0, 0);

        var details = Ui.ReadOnlyBox(BuildDetails(plan, request));
        details.Margin = new Padding(10, 10, 10, 6);
        root.Controls.Add(details, 0, 1);

        var prompt = Ui.Wrapping(Strings.ConfirmationPrompt(phrase));
        prompt.Margin = new Padding(10, 4, 10, 4);
        prompt.ForeColor = Ui.DangerColor;
        prompt.Font = new Font(Control.DefaultFont, FontStyle.Bold);
        root.Controls.Add(prompt, 0, 2);

        var inputRow = Ui.Table(2, 1);
        inputRow.AutoSize = true;
        inputRow.Margin = new Padding(7, 0, 7, 0);
        inputRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        inputRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        _input = new TextBox
        {
            Dock = DockStyle.Fill,
            Font = new Font(FontFamily.GenericMonospace, 12F, FontStyle.Bold),
            MaxLength = 64,
            CharacterCasing = CharacterCasing.Normal,
        };
        inputRow.Controls.Add(Ui.Text(UiText.ConfirmInputLabel), 0, 0);
        inputRow.Controls.Add(_input, 1, 0);
        root.Controls.Add(inputRow, 0, 3);

        _matchLabel = Ui.Wrapping(UiText.ConfirmNoMatch);
        _matchLabel.Margin = new Padding(10, 2, 10, 2);
        root.Controls.Add(_matchLabel, 0, 4);

        var buttons = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.RightToLeft,
            Dock = DockStyle.Fill,
            AutoSize = true,
            Margin = new Padding(6),
        };
        var cancel = Ui.Button(UiText.Cancel);
        cancel.DialogResult = DialogResult.Cancel;
        _goButton = Ui.Button(UiText.ConfirmGoCountdown(_remaining));
        _goButton.MinimumSize = new Size(150, 34);
        _goButton.Enabled = false;
        _goButton.ForeColor = Ui.DangerColor;
        _goButton.Font = new Font(Control.DefaultFont, FontStyle.Bold);
        buttons.Controls.Add(cancel);
        buttons.Controls.Add(_goButton);
        root.Controls.Add(buttons, 0, 5);

        Controls.Add(root);

        // No AcceptButton on purpose: Enter must never start the erase by accident. Esc cancels.
        CancelButton = cancel;

        _input.TextChanged += (_, _) => UpdateGoButton();
        _goButton.Click += (_, _) =>
        {
            // Re-check at click time; the service checks once more before acting.
            if (_remaining > 0 || !ConfirmationPhrase.Matches(_disk, _input.Text)) return;
            DialogResult = DialogResult.OK;
            Close();
        };
        _timer.Tick += (_, _) =>
        {
            if (_remaining > 0) _remaining--;
            if (_remaining == 0) _timer.Stop();
            UpdateGoButton();
        };

        ResumeLayout(false);
        PerformLayout();
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        _input.Focus();
        _timer.Start();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _timer.Dispose();
        base.Dispose(disposing);
    }

    private void UpdateGoButton()
    {
        bool matches = ConfirmationPhrase.Matches(_disk, _input.Text);
        _matchLabel.Text = matches ? UiText.ConfirmMatch : UiText.ConfirmNoMatch;
        _matchLabel.ForeColor = matches ? Ui.SuccessColor : SystemColors.ControlText;
        _goButton.Text = _remaining > 0 ? UiText.ConfirmGoCountdown(_remaining) : UiText.ConfirmGo;
        _goButton.Enabled = matches && _remaining == 0;
    }

    private static string BuildDetails(ErasePlan plan, EraseRequest request)
    {
        var disk = plan.Disk;
        var sb = new StringBuilder();

        sb.AppendLine(UiText.ConfirmTargetHeader);
        sb.AppendLine($"  {disk.DisplayName}");
        string model = string.Join(" ", new[] { disk.Vendor, disk.Model }.Where(s => !string.IsNullOrWhiteSpace(s)));
        sb.AppendLine($"  {Strings.ReportModel}: {(model.Length > 0 ? model : Strings.UnknownModel)}");
        sb.AppendLine($"  {Strings.ReportSerial}: {(disk.SerialNumber.Length > 0 ? disk.SerialNumber : Strings.Unknown)}");
        sb.AppendLine($"  {Strings.ReportSize}: {Strings.FormatSize(disk.SizeBytes)} ({disk.SizeBytes:N0} bytes)");
        sb.AppendLine($"  {Strings.ReportBus}: {disk.BusType}");
        var letters = disk.DriveLetters;
        sb.AppendLine($"  {UiText.ConfirmLettersLabel}: {(letters.Count > 0 ? string.Join(", ", letters) : UiText.ConfirmNoLetters)}");
        sb.AppendLine();

        sb.AppendLine(UiText.ConfirmVolumesHeader);
        if (disk.Volumes.Count == 0) sb.AppendLine($"  {UiText.NoVolumes}");
        foreach (var volume in disk.Volumes)
        {
            string size = volume.SizeBytes > 0 ? $", {Strings.FormatSize(volume.SizeBytes)}" : "";
            string notes = MainForm.VolumeNotes(volume, disk.Index);
            sb.AppendLine($"  - {volume.DisplayName}{size}{(notes.Length > 0 ? $" [{notes}]" : "")}");
            foreach (string mount in volume.MountPoints.Where(m => m.Length > 3))
                sb.AppendLine($"      {mount}");
        }
        sb.AppendLine();

        sb.AppendLine(UiText.ConfirmPlanHeader);
        int n = 1;
        foreach (var step in plan.Steps)
        {
            sb.AppendLine($"  {n++}. {step.Method.GetDisplayName()} - {Strings.AvailabilityName(step.Capability.Availability)}");
            if (step.Rationale.Length > 0) sb.AppendLine($"      {step.Rationale}");
        }
        if (plan.EstimatedDuration is { } estimate)
            sb.AppendLine($"  {UiText.EstimatedDuration(Strings.FormatDuration(estimate))}");
        sb.AppendLine();

        if (plan.Steps.Any(s => s.Method == EraseMethod.Overwrite))
        {
            var o = request.Overwrite;
            sb.AppendLine(UiText.ConfirmOverwriteHeader);
            sb.AppendLine($"  {UiText.PassesSummary(string.Join(" → ", o.Passes.Select(Strings.PatternName)))}");
            sb.AppendLine($"  {UiText.VerifyLabel} {Strings.VerifyModeName(o.Verify)}");
            sb.AppendLine($"  {Strings.ReportTrim}: {(o.TrimAfter ? Strings.Yes : Strings.No)}");
            sb.AppendLine();
        }

        var warnings = plan.Warnings.ToList();
        if (request.ForceDismount) warnings.Add(UiText.ConfirmForceDismountNote);
        if (warnings.Count > 0)
        {
            sb.AppendLine(UiText.ConfirmWarningsHeader);
            foreach (string w in warnings) sb.AppendLine($"  ! {w}");
        }

        return sb.ToString().TrimEnd();
    }
}
