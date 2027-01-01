using System.Diagnostics;
using System.Globalization;
using SecureErase.Core;

namespace SecureErase.Cli;

/// <summary>
/// Renders <see cref="EraseProgress"/> as one live console line (carriage return, no scrolling). When output is
/// redirected it prints a plain line on every stage/pass change and otherwise at most every 30 seconds.
/// A one-second timer keeps the elapsed time moving while a blocking firmware command reports nothing.
/// Thread-safe: reports arrive on worker threads, messages from the Ctrl+C handler thread.
/// </summary>
public sealed class ProgressRenderer : IProgress<EraseProgress>, IDisposable
{
    private static readonly char[] Spinner = ['|', '/', '-', '\\'];
    private static readonly TimeSpan RedirectedInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan LiveInterval = TimeSpan.FromMilliseconds(200);

    private readonly IConsole _console;
    private readonly object _gate = new();      // guards the console and the drawing state
    private readonly object _pendingLock = new(); // guards _pending only; never held while writing to the console
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly Timer? _timer;
    private readonly bool _deferred;
    private EraseProgress? _pending;
    private TimeSpan _pendingAt;
    private bool _terminalSeen;
    private EraseProgress? _last;
    private TimeSpan _lastReportAt;
    private TimeSpan _lastDrawAt = TimeSpan.MinValue;
    private (EraseStage Stage, EraseMethod? Method, int Pass) _lastKey = (EraseStage.Validating, null, -1);
    private int _lineWidth;
    private int _spin;
    private bool _finished;
    private volatile int _stage = -1;

    public ProgressRenderer(IConsole console, bool startTimer = true) : this(console, startTimer, deferDrawing: startTimer) { }

    /// <param name="deferDrawing">On an interactive console, <see cref="Report"/> only stores the latest snapshot and
    /// the timer thread draws it. The engine reports on its own worker thread, and a console write blocks for as
    /// long as the user holds a text selection in the window (QuickEdit): drawing there would stall the erase.</param>
    internal ProgressRenderer(IConsole console, bool startTimer, bool deferDrawing)
    {
        _console = console ?? throw new ArgumentNullException(nameof(console));
        _deferred = deferDrawing && console.IsOutputInteractive;
        if (startTimer && console.IsOutputInteractive)
            _timer = new Timer(_ => Tick(), null, LiveInterval, LiveInterval);
    }

    /// <summary>The stage of the most recent report; null before the first one.</summary>
    public EraseStage? CurrentStage => _stage < 0 ? null : (EraseStage)_stage;

    public void Report(EraseProgress value)
    {
        if (value is null) return;
        if (_deferred)
        {
            lock (_pendingLock)
            {
                if (_terminalSeen) return;
                _terminalSeen = value.IsTerminal;
                _stage = (int)value.Stage;
                _pending = value;
                _pendingAt = _clock.Elapsed;
            }
            return;
        }
        lock (_gate) Apply(value, _clock.Elapsed);
    }

    // Caller holds _gate.
    private void Apply(EraseProgress value, TimeSpan reportedAt)
    {
        if (_finished) return;
        _stage = (int)value.Stage;
        _last = value;
        _lastReportAt = reportedAt;

        var key = (value.Stage, value.Method, value.PassNumber);
        bool changed = key != _lastKey;
        _lastKey = key;

        if (value.IsTerminal)
        {
            _finished = true;
            ClearLine();
            return;
        }

        if (_console.IsOutputInteractive)
        {
            if (changed || _clock.Elapsed - _lastDrawAt >= LiveInterval) Draw(value, CurrentElapsed(value));
        }
        else if (changed || _clock.Elapsed - _lastDrawAt >= RedirectedInterval)
        {
            _lastDrawAt = _clock.Elapsed;
            _console.WriteLine(FormatLine(value, value.Elapsed, null));
        }
    }

    // Caller holds _gate. Moves a stored snapshot (deferred mode) into the drawing state.
    private void DrainPending()
    {
        EraseProgress? pending;
        TimeSpan at;
        lock (_pendingLock)
        {
            pending = _pending;
            at = _pendingAt;
            _pending = null;
        }
        if (pending is not null) Apply(pending, at);
    }

    /// <summary>Prints <paramref name="message"/> on its own line without garbling the live progress line.</summary>
    public void WriteMessage(string message, ConsoleTone tone = ConsoleTone.Warning)
    {
        lock (_gate)
        {
            DrainPending();
            ClearLine();
            _console.WriteLine(message, tone);
            if (!_finished && _last is not null && _console.IsOutputInteractive) Draw(_last, CurrentElapsed(_last));
        }
    }

    /// <summary>Removes the live line (call before printing the result).</summary>
    public void Finish()
    {
        lock (_gate)
        {
            _finished = true;
            ClearLine();
        }
    }

    public void Dispose()
    {
        _timer?.Dispose();
        Finish();
    }

    /// <summary>Timer callback: draws the latest stored snapshot, or keeps the elapsed time moving.</summary>
    internal void Tick()
    {
        // A previous tick may still be blocked inside a console write: never queue up behind it.
        if (!Monitor.TryEnter(_gate)) return;
        try
        {
            DrainPending();
            if (_finished || _last is null) return;
            if (_clock.Elapsed - _lastDrawAt < TimeSpan.FromMilliseconds(900)) return;
            Draw(_last, CurrentElapsed(_last));
        }
        finally
        {
            Monitor.Exit(_gate);
        }
    }

    // Elapsed of the last report plus the time since it arrived, so the clock keeps running between reports.
    private TimeSpan CurrentElapsed(EraseProgress last) => last.Elapsed + (_clock.Elapsed - _lastReportAt);

    private void Draw(EraseProgress value, TimeSpan elapsed)
    {
        _lastDrawAt = _clock.Elapsed;
        _spin = (_spin + 1) % Spinner.Length;
        string line = TextLayout.Truncate(FormatLine(value, elapsed, Spinner[_spin]), Math.Max(20, _console.Width - 1));
        int width = TextLayout.DisplayWidth(line);
        int pad = Math.Max(0, _lineWidth - width);
        _console.Write("\r" + line + new string(' ', pad));
        _lineWidth = width;
    }

    private void ClearLine()
    {
        if (_lineWidth > 0 && _console.IsOutputInteractive)
            _console.Write("\r" + new string(' ', _lineWidth) + "\r");
        _lineWidth = 0;
    }

    /// <summary>Formats one progress line: stage, method, pass, percent, bytes, speed, remaining and elapsed time.</summary>
    public static string FormatLine(EraseProgress p, TimeSpan elapsed, char? spinner)
    {
        var parts = new List<string>();
        string head = $"[{Strings.StageName(p.Stage)}]";
        if (p.Method is { } method) head += " " + method.GetDisplayName();
        parts.Add(head);

        if (p.PassCount > 1 && p.PassNumber > 0) parts.Add(CliStrings.ProgressPass(p.PassNumber, p.PassCount));

        if (p.Percent is { } percent)
            parts.Add(Percent(percent));
        else if (spinner is { } s)
            parts.Add(s.ToString());
        else
            parts.Add(CliStrings.ProgressIndeterminate);

        if (p.OverallPercent is { } overall && (p.Percent is null || Math.Abs(overall - p.Percent.Value) >= 0.05))
            parts.Add(CliStrings.ProgressOverall(Percent(overall)));

        if (p.BytesTotal > 0) parts.Add($"{Strings.FormatSize(p.BytesDone)} / {Strings.FormatSize(p.BytesTotal)}");
        if (p.BytesPerSecond > 0) parts.Add($"{Strings.FormatSize((long)p.BytesPerSecond)}/s");
        if (p.EstimatedRemaining is { } remaining) parts.Add(CliStrings.ProgressRemaining(Strings.FormatDuration(remaining)));
        parts.Add(CliStrings.ProgressElapsed(Strings.FormatDuration(elapsed)));
        return string.Join("  ", parts);
    }

    private static string Percent(double value) =>
        Math.Clamp(value, 0, 100).ToString("0.0", CultureInfo.InvariantCulture) + "%";
}
