namespace SecureErase.Core;

/// <summary>Coarse stage of an erase operation.</summary>
public enum EraseStage
{
    /// <summary>Re-enumerating the disk, safety checks.</summary>
    Validating = 0,
    /// <summary>Read-only capability probing (IDENTIFY, log pages).</summary>
    Probing,
    /// <summary>Locking and dismounting volumes, opening the disk.</summary>
    PreparingDisk,
    /// <summary>A firmware erase command is running.</summary>
    FirmwareErasing,
    /// <summary>An overwrite pass is running.</summary>
    Overwriting,
    /// <summary>Read-back verification.</summary>
    Verifying,
    /// <summary>Whole-disk TRIM.</summary>
    Trimming,
    /// <summary>Deleting the drive layout, refreshing disk properties, releasing locks.</summary>
    Finalizing,
    /// <summary>Terminal: succeeded.</summary>
    Completed,
    /// <summary>Terminal: failed or refused.</summary>
    Failed,
    /// <summary>Terminal: canceled by the user.</summary>
    Canceled,
}

/// <summary>
/// Progress snapshot. Reported at most a few times per second; the terminal stage
/// (<see cref="EraseStage.Completed"/>/<see cref="EraseStage.Failed"/>/<see cref="EraseStage.Canceled"/>) is
/// always reported exactly once, last. Instances are immutable and may be marshalled to a UI thread.
/// </summary>
public sealed record EraseProgress
{
    public required EraseStage Stage { get; init; }

    /// <summary>The concrete method currently running; null during validation / probing.</summary>
    public EraseMethod? Method { get; init; }

    /// <summary>1-based current pass (overwrite pass, or 1 for firmware); 0 when not applicable.</summary>
    public int PassNumber { get; init; }
    /// <summary>Total number of passes; 0 when not applicable.</summary>
    public int PassCount { get; init; }

    /// <summary>Bytes processed in the CURRENT stage/pass; 0 when not applicable (firmware).</summary>
    public long BytesDone { get; init; }
    /// <summary>Total bytes of the CURRENT stage/pass; 0 when not applicable.</summary>
    public long BytesTotal { get; init; }

    /// <summary>Completion of the CURRENT stage/pass in the range 0..100, or null when indeterminate
    /// (e.g. ATA SECURITY ERASE UNIT, which blocks without progress information).</summary>
    public double? Percent { get; init; }

    /// <summary>Completion of the whole operation (all passes + verification) in 0..100, or null when indeterminate.</summary>
    public double? OverallPercent { get; init; }

    /// <summary>Smoothed throughput in bytes per second; 0 when not applicable.</summary>
    public double BytesPerSecond { get; init; }

    /// <summary>Estimated time remaining for the whole operation; null when unknown.</summary>
    public TimeSpan? EstimatedRemaining { get; init; }

    /// <summary>Wall-clock time since ExecuteAsync started.</summary>
    public TimeSpan Elapsed { get; init; }

    /// <summary>Korean status line for the user (never null).</summary>
    public string Message { get; init; } = "";

    /// <summary>True for the terminal stages.</summary>
    public bool IsTerminal => Stage is EraseStage.Completed or EraseStage.Failed or EraseStage.Canceled;
}
