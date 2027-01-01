using System.Diagnostics;
using SecureErase.Core;

namespace SecureErase.Gui;

/// <summary>
/// Runs <see cref="ISecureEraseService.ExecuteAsync"/> and shows its progress. The dialog cannot be closed while the
/// erase runs; it closes itself when the service returns and exposes <see cref="Result"/> (or <see cref="Error"/>).
/// </summary>
internal sealed class ProgressForm : Form
{
    private readonly ISecureEraseService _service;
    private readonly EraseRequest _request;
    private readonly CancellationTokenSource _cts = new();
    private readonly Stopwatch _clock = new();
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 500 };

    private readonly Label _stageValue;
    private readonly Label _messageLabel;
    private readonly ProgressBar _bar;
    private readonly Label _overallValue;
    private readonly Label _passValue;
    private readonly Label _currentValue;
    private readonly Label _speedValue;
    private readonly Label _remainingValue;
    private readonly Label _elapsedValue;
    private readonly TextBox _log;
    private readonly Button _cancelButton;
    private readonly Label _cancelHint;

    private bool _running;
    private bool _cancelRequested;
    private bool _nonCancelable;
    private bool _sleepBlocked;
    private bool _shutdownBlocked;
    private (EraseStage Stage, EraseMethod? Method, int Pass) _lastLoggedKey = ((EraseStage)(-1), null, -1);
    private string _lastLoggedMessage = "";
    private TimeSpan _lastLogTime = TimeSpan.MinValue;

    /// <summary>The service's result; null when the run has not finished or ExecuteAsync threw.</summary>
    public EraseResult? Result { get; private set; }

    /// <summary>The exception thrown by ExecuteAsync (should not happen; the service reports failures in the result).</summary>
    public Exception? Error { get; private set; }

    public ProgressForm(ISecureEraseService service, EraseRequest request, DiskInfo disk)
    {
        _service = service;
        _request = request;
        Ui.InitForm(this);
        SuspendLayout();

        Text = UiText.ProgressTitle;
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = false;
        MaximizeBox = false;
        ClientSize = new Size(780, 560);
        MinimumSize = new Size(600, 440);

        var root = Ui.Table(1, 7);
        root.Padding = new Padding(10);
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // disk
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // message
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // bar
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // stats
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));  // log
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // cancel hint
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));      // buttons

        var diskLabel = Ui.Wrapping(disk.DisplayName);
        diskLabel.Font = new Font(Control.DefaultFont, FontStyle.Bold);
        root.Controls.Add(diskLabel, 0, 0);

        _messageLabel = Ui.Wrapping(UiText.ProgressStarting);
        root.Controls.Add(_messageLabel, 0, 1);

        var barRow = Ui.Table(2, 1);
        barRow.AutoSize = true;
        barRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        barRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _bar = new ProgressBar
        {
            Dock = DockStyle.Fill,
            Minimum = 0,
            Maximum = 1000,
            Style = ProgressBarStyle.Marquee,
            MarqueeAnimationSpeed = 30,
            MinimumSize = new Size(0, 24),
            Margin = new Padding(3, 6, 3, 6),
        };
        _overallValue = Ui.Text(UiText.Dash, bold: true);
        _overallValue.MinimumSize = new Size(64, 0);
        _overallValue.TextAlign = ContentAlignment.MiddleRight;
        barRow.Controls.Add(_bar, 0, 0);
        barRow.Controls.Add(_overallValue, 1, 0);
        root.Controls.Add(barRow, 0, 2);

        var stats = Ui.Table(4, 3);
        stats.AutoSize = true;
        stats.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        stats.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        stats.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        stats.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        for (int i = 0; i < 3; i++) stats.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _stageValue = Ui.Text(UiText.Dash, bold: true);
        _passValue = Ui.Text(UiText.Dash);
        _currentValue = Ui.Text(UiText.Dash);
        _speedValue = Ui.Text(UiText.Dash);
        _remainingValue = Ui.Text(UiText.Dash);
        _elapsedValue = Ui.Text(UiText.Dash);
        stats.Controls.Add(Ui.Text(UiText.LabelStage), 0, 0);
        stats.Controls.Add(_stageValue, 1, 0);
        stats.Controls.Add(Ui.Text(UiText.LabelPass), 2, 0);
        stats.Controls.Add(_passValue, 3, 0);
        stats.Controls.Add(Ui.Text(UiText.LabelCurrent), 0, 1);
        stats.Controls.Add(_currentValue, 1, 1);
        stats.Controls.Add(Ui.Text(UiText.LabelSpeed), 2, 1);
        stats.Controls.Add(_speedValue, 3, 1);
        stats.Controls.Add(Ui.Text(UiText.LabelElapsed), 0, 2);
        stats.Controls.Add(_elapsedValue, 1, 2);
        stats.Controls.Add(Ui.Text(UiText.LabelRemaining), 2, 2);
        stats.Controls.Add(_remainingValue, 3, 2);
        root.Controls.Add(stats, 0, 3);

        _log = Ui.ReadOnlyBox();
        _log.Margin = new Padding(3, 8, 3, 6);
        root.Controls.Add(_log, 0, 4);

        _cancelHint = Ui.Wrapping(UiText.CancelHint);
        root.Controls.Add(_cancelHint, 0, 5);

        _cancelButton = Ui.Button(UiText.CancelErase);
        _cancelButton.Anchor = AnchorStyles.Right;
        _cancelButton.MinimumSize = new Size(140, 32);
        root.Controls.Add(_cancelButton, 0, 6);

        Controls.Add(root);

        _cancelButton.Click += (_, _) => AskCancel();
        _timer.Tick += (_, _) => _elapsedValue.Text = Strings.FormatDuration(_clock.Elapsed);

        ResumeLayout(false);
        PerformLayout();
    }

    protected override async void OnShown(EventArgs e)
    {
        base.OnShown(e);
        if (_running || Result is not null || Error is not null) return;

        _running = true;
        _clock.Start();
        _timer.Start();
        BlockSleepAndShutdown();

        // Created on the UI thread: callbacks are marshalled here by the captured SynchronizationContext.
        var progress = new Progress<EraseProgress>(OnProgress);
        try
        {
            var token = _cts.Token;
            Result = await Task.Run(() => _service.ExecuteAsync(_request, progress, token));
        }
        catch (Exception ex)
        {
            // Not expected (the service returns failures as results). Never treated as success.
            Error = ex;
        }
        finally
        {
            _running = false;
            _clock.Stop();
            _timer.Stop();
            UnblockSleepAndShutdown();
        }

        if (IsDisposed) return;
        DialogResult = DialogResult.OK;
        Close();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (_running)
        {
            // Never close (and never let Windows shut down silently) while the drive is being erased.
            e.Cancel = true;
            if (e.CloseReason == CloseReason.UserClosing)
            {
                if (_nonCancelable) Ui.Warn(this, UiText.CloseBlockedFirmware);
                else if (_cancelRequested) Ui.Info(this, UiText.CloseBlockedCanceling);
                else AskCancel();
            }
        }
        base.OnFormClosing(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _timer.Dispose();
            _cts.Dispose();
        }
        base.Dispose(disposing);
    }

    // ------------------------------------------------------------------------------------------------------------

    private void AskCancel()
    {
        if (!_running || _cancelRequested) return;
        if (_nonCancelable)
        {
            Ui.Warn(this, UiText.CloseBlockedFirmware);
            return;
        }

        var answer = MessageBox.Show(this, UiText.CancelConfirm, Strings.ProductName, MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
        if (answer != DialogResult.Yes) return;

        // The state may have changed while the question was open.
        if (!_running || _cancelRequested) return;
        if (_nonCancelable)
        {
            Ui.Warn(this, UiText.CloseBlockedFirmware);
            return;
        }

        _cancelRequested = true;
        _cts.Cancel();
        AppendLog(UiText.CancelPending);
        UpdateCancelUi();
    }

    private void UpdateCancelUi()
    {
        if (_nonCancelable)
        {
            _cancelButton.Enabled = false;
            _cancelButton.Text = UiText.CancelErase;
            _cancelHint.Text = UiText.CancelNotPossibleFirmware;
            _cancelHint.ForeColor = Ui.DangerColor;
        }
        else if (_cancelRequested)
        {
            _cancelButton.Enabled = false;
            _cancelButton.Text = UiText.CancelRequested;
            _cancelHint.Text = UiText.CancelPending;
            _cancelHint.ForeColor = SystemColors.ControlText;
        }
        else
        {
            _cancelButton.Enabled = true;
            _cancelButton.Text = UiText.CancelErase;
            _cancelHint.Text = UiText.CancelHint;
            _cancelHint.ForeColor = SystemColors.ControlText;
        }
    }

    private void OnProgress(EraseProgress p)
    {
        if (!_running || IsDisposed) return;

        // A firmware erase runs inside the drive and cannot be aborted once started.
        bool nonCancelable = p.Stage == EraseStage.FirmwareErasing;
        if (nonCancelable != _nonCancelable)
        {
            _nonCancelable = nonCancelable;
            UpdateCancelUi();
        }

        string stage = Strings.StageName(p.Stage);
        if (p.Method is { } method) stage = $"{stage} - {method.GetDisplayName()}";
        _stageValue.Text = stage;
        if (p.Message.Length > 0) _messageLabel.Text = p.Message;

        if (p.OverallPercent is { } overall && !double.IsNaN(overall))
        {
            double clamped = Math.Clamp(overall, 0, 100);
            if (_bar.Style != ProgressBarStyle.Continuous) _bar.Style = ProgressBarStyle.Continuous;
            _bar.Value = (int)Math.Round(clamped * 10);
            _overallValue.Text = UiText.Percent(clamped);
        }
        else
        {
            if (_bar.Style != ProgressBarStyle.Marquee) _bar.Style = ProgressBarStyle.Marquee;
            _overallValue.Text = UiText.Dash;
        }

        _passValue.Text = p.PassCount > 0 ? UiText.PassOf(p.PassNumber, p.PassCount) : UiText.Dash;

        string current = p.Percent is { } pct && !double.IsNaN(pct) ? UiText.Percent(Math.Clamp(pct, 0, 100)) : UiText.Dash;
        if (p.BytesTotal > 0)
            current += $"  ({UiText.BytesOf(Strings.FormatSize(p.BytesDone), Strings.FormatSize(p.BytesTotal))})";
        _currentValue.Text = current;

        _speedValue.Text = p.BytesPerSecond > 0 ? UiText.PerSecond(Strings.FormatSize((long)p.BytesPerSecond)) : UiText.Dash;
        _remainingValue.Text = p.EstimatedRemaining is { } eta ? Strings.FormatDuration(eta) : UiText.Calculating;

        // Log a line when the stage / method / pass changes, or when the text changes (rate limited).
        var key = (p.Stage, p.Method, p.PassNumber);
        bool keyChanged = key != _lastLoggedKey;
        bool messageChanged = p.Message.Length > 0 && p.Message != _lastLoggedMessage;
        if (keyChanged || (messageChanged && _clock.Elapsed - _lastLogTime >= TimeSpan.FromSeconds(2)))
        {
            _lastLoggedKey = key;
            _lastLoggedMessage = p.Message;
            _lastLogTime = _clock.Elapsed;
            AppendLog(p.Message.Length > 0 ? $"[{stage}] {p.Message}" : $"[{stage}]");
        }
    }

    private void AppendLog(string line)
    {
        if (_log.TextLength > 200_000) _log.Clear();
        _log.AppendText($"{DateTime.Now:HH:mm:ss}  {line}{Environment.NewLine}");
    }

    // ------------------------------------------------------------------------------------------------------------
    // Keep the PC awake. SetThreadExecutionState is per thread, so set and clear it on the UI thread, which lives for
    // the whole run (the worker threads of the erase are pool threads).
    // ------------------------------------------------------------------------------------------------------------

    private void BlockSleepAndShutdown()
    {
        try
        {
            _sleepBlocked = GuiNative.SetThreadExecutionState(GuiNative.EsContinuous | GuiNative.EsSystemRequired) != 0;
            _shutdownBlocked = GuiNative.ShutdownBlockReasonCreate(Handle, UiText.ShutdownBlockReason);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            _sleepBlocked = false;
        }
        AppendLog(_sleepBlocked ? UiText.SleepBlocked : UiText.SleepBlockFailed);
    }

    private void UnblockSleepAndShutdown()
    {
        try
        {
            if (_sleepBlocked) GuiNative.SetThreadExecutionState(GuiNative.EsContinuous);
            if (_shutdownBlocked && IsHandleCreated) GuiNative.ShutdownBlockReasonDestroy(Handle);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // Nothing to undo.
        }
        _sleepBlocked = false;
        _shutdownBlocked = false;
    }
}
