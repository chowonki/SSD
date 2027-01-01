namespace SecureErase.Core;

/// <summary>
/// Throttles progress reports and computes smoothed throughput / remaining time for byte-oriented work.
/// "Work" is the number of bytes of the whole operation (all passes plus verification). Not thread-safe.
/// </summary>
public sealed class ProgressTracker
{
    private readonly TimeProvider _time;
    private readonly IProgress<EraseProgress>? _sink;
    private readonly TimeSpan _minInterval;
    private readonly long _start;
    private long _lastReport;
    private bool _reportedOnce;
    private long _speedSampleTime;
    private long _speedSampleDone;

    public ProgressTracker(TimeProvider timeProvider, IProgress<EraseProgress>? sink, long totalWorkBytes, TimeSpan? minInterval = null)
    {
        _time = timeProvider ?? TimeProvider.System;
        _sink = sink;
        TotalWork = Math.Max(0, totalWorkBytes);
        _minInterval = minInterval ?? TimeSpan.FromMilliseconds(250);
        _start = _time.GetTimestamp();
        _speedSampleTime = _start;
    }

    /// <summary>Total bytes of work of the whole operation.</summary>
    public long TotalWork { get; }

    /// <summary>Bytes of work done so far.</summary>
    public long WorkDone { get; private set; }

    /// <summary>Smoothed throughput in bytes per second (0 until the first sample).</summary>
    public double BytesPerSecond { get; private set; }

    public TimeSpan Elapsed => _time.GetElapsedTime(_start);

    /// <summary>Overall completion 0..100; null when the total is unknown.</summary>
    public double? OverallPercent => TotalWork > 0 ? Math.Clamp(WorkDone * 100.0 / TotalWork, 0, 100) : null;

    /// <summary>Estimated remaining time; null while no throughput is known.</summary>
    public TimeSpan? EstimatedRemaining
    {
        get
        {
            if (BytesPerSecond <= 0 || TotalWork <= 0) return null;
            double seconds = Math.Max(0, TotalWork - WorkDone) / BytesPerSecond;
            return seconds > TimeSpan.MaxValue.TotalSeconds / 2 ? null : TimeSpan.FromSeconds(seconds);
        }
    }

    /// <summary>Advances the work counter and refreshes the throughput estimate (sampled about once per second).</summary>
    public void Advance(long bytes)
    {
        WorkDone += bytes;
        long now = _time.GetTimestamp();
        double seconds = _time.GetElapsedTime(_speedSampleTime, now).TotalSeconds;
        if (seconds >= 1.0)
        {
            double instant = (WorkDone - _speedSampleDone) / seconds;
            BytesPerSecond = BytesPerSecond <= 0 ? instant : (BytesPerSecond * 0.7) + (instant * 0.3);
            _speedSampleTime = now;
            _speedSampleDone = WorkDone;
        }
    }

    /// <summary>Reports a snapshot unless the previous report was less than the minimum interval ago
    /// (<paramref name="force"/> bypasses the throttle). Returns true when a report was sent.</summary>
    public bool Report(EraseStage stage, EraseMethod? method, int passNumber, int passCount, long stageDone, long stageTotal,
        string message, bool force = false)
    {
        if (_sink is null) return false;
        long now = _time.GetTimestamp();
        if (!force && _reportedOnce && _time.GetElapsedTime(_lastReport, now) < _minInterval) return false;
        _lastReport = now;
        _reportedOnce = true;
        _sink.Report(new EraseProgress
        {
            Stage = stage,
            Method = method,
            PassNumber = passNumber,
            PassCount = passCount,
            BytesDone = stageDone,
            BytesTotal = stageTotal,
            Percent = stageTotal > 0 ? Math.Clamp(stageDone * 100.0 / stageTotal, 0, 100) : null,
            OverallPercent = OverallPercent,
            BytesPerSecond = BytesPerSecond,
            EstimatedRemaining = EstimatedRemaining,
            Elapsed = Elapsed,
            Message = message,
        });
        return true;
    }
}
