namespace SecureErase.Core;

/// <summary>Sink for step log entries. Implementations must be thread-safe.</summary>
public interface IEraseLog
{
    /// <summary>Appends an entry.</summary>
    void Add(EraseLogEntry entry);
}

/// <summary>Default thread-safe in-memory log, plus convenience helpers for writing entries.</summary>
public sealed class EraseLog : IEraseLog
{
    private readonly List<EraseLogEntry> _entries = [];
    private readonly TimeProvider _time;

    public EraseLog(TimeProvider? timeProvider = null) => _time = timeProvider ?? TimeProvider.System;

    public void Add(EraseLogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        lock (_entries) _entries.Add(entry);
    }

    /// <summary>Snapshot copy of all entries in insertion order.</summary>
    public IReadOnlyList<EraseLogEntry> Entries
    {
        get { lock (_entries) return _entries.ToArray(); }
    }

    /// <summary>Current UTC time of this log's clock.</summary>
    public DateTimeOffset Now => _time.GetUtcNow();
}

/// <summary>Helpers for producing log entries on any <see cref="IEraseLog"/> (timestamps are UTC now).</summary>
public static class EraseLogExtensions
{
    public static void Info(this IEraseLog log, string step, string message, EraseMethod? method = null, DeviceStatus? status = null) =>
        log.Add(Create(EraseLogLevel.Info, step, message, method, status));

    public static void Warn(this IEraseLog log, string step, string message, EraseMethod? method = null, DeviceStatus? status = null) =>
        log.Add(Create(EraseLogLevel.Warning, step, message, method, status));

    public static void Error(this IEraseLog log, string step, string message, EraseMethod? method = null, DeviceStatus? status = null) =>
        log.Add(Create(EraseLogLevel.Error, step, message, method, status));

    private static EraseLogEntry Create(EraseLogLevel level, string step, string message, EraseMethod? method, DeviceStatus? status) =>
        new()
        {
            Timestamp = DateTimeOffset.UtcNow,
            Level = level,
            Step = step,
            Message = message,
            Method = method,
            Status = status,
        };
}
