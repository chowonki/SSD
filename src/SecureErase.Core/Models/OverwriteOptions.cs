namespace SecureErase.Core;

/// <summary>Data written by one overwrite pass.</summary>
public enum OverwritePattern
{
    /// <summary>Every byte 0x00.</summary>
    Zeros = 0,
    /// <summary>Every byte 0xFF.</summary>
    Ones,
    /// <summary>Cryptographically strong pseudo-random data. The engine must generate it from a per-pass secret key
    /// with a seekable stream generator so that the expected content of any offset can be regenerated for verification.</summary>
    Random,
}

/// <summary>Read-back verification mode.</summary>
public enum VerifyMode
{
    /// <summary>No read-back. <see cref="VerificationOutcome.NotRequested"/> is reported.</summary>
    None = 0,
    /// <summary>Read back a sample: always the first and the last chunk, plus <see cref="OverwriteOptions.SampleCount"/>
    /// chunks at uniformly random chunk-aligned offsets.</summary>
    Sample,
    /// <summary>Read back every byte of the disk.</summary>
    Full,
}

/// <summary>
/// Options of the whole-drive overwrite (<see cref="EraseMethod.Overwrite"/>).
/// The overwrite covers the byte range [0, Length) of the raw disk, where Length is rounded DOWN to a multiple of
/// the logical sector size (a non-zero remainder is reported as an error, never ignored silently).
/// </summary>
public sealed record OverwriteOptions
{
    /// <summary>Default chunk size: 4 MiB.</summary>
    public const int DefaultChunkSizeBytes = 4 * 1024 * 1024;
    /// <summary>Largest accepted chunk size: 64 MiB.</summary>
    public const int MaxChunkSizeBytes = 64 * 1024 * 1024;
    /// <summary>Largest accepted number of passes.</summary>
    public const int MaxPasses = 35;
    /// <summary>Size of the head and tail regions zeroed after a final random pass: 1 MiB each.</summary>
    public const int HeadTailZeroBytes = 1024 * 1024;

    /// <summary>The passes, executed in list order. Must contain 1..<see cref="MaxPasses"/> entries. Default: one pass of zeros.</summary>
    public IReadOnlyList<OverwritePattern> Passes { get; init; } = [OverwritePattern.Zeros];

    /// <summary>Verification performed after the LAST pass against the content that pass wrote
    /// (earlier passes are not verified). Default: <see cref="VerifyMode.Sample"/>.</summary>
    public VerifyMode Verify { get; init; } = VerifyMode.Sample;

    /// <summary>Number of random sample chunks for <see cref="VerifyMode.Sample"/> (in addition to first and last chunk). &gt;= 0.</summary>
    public int SampleCount { get; init; } = 64;

    /// <summary>Issue a whole-disk TRIM after the overwrite (and verification) finished. TRIM is best-effort:
    /// a rejected TRIM is reported in <see cref="EraseResult.Trim"/> and never turns a successful overwrite into a failure.
    /// TRIM is skipped (reported <see cref="TrimOutcome.Skipped"/>) after a failed/incomplete overwrite.</summary>
    public bool TrimAfter { get; init; } = true;

    /// <summary>I/O size in bytes. Must be &gt; 0, &lt;= <see cref="MaxChunkSizeBytes"/> and a multiple of the disk's
    /// PHYSICAL sector size; otherwise the engine refuses to start (no silent rounding).</summary>
    public int ChunkSizeBytes { get; init; } = DefaultChunkSizeBytes;

    /// <summary>When the last pass is <see cref="OverwritePattern.Random"/>, zero the first and last
    /// <see cref="HeadTailZeroBytes"/> afterwards (after verification) so no bogus MBR/GPT signature remains. Default true.</summary>
    public bool ZeroHeadAndTailAfterRandom { get; init; } = true;

    /// <summary>How many times a failed chunk write is retried before it is subdivided down to single logical sectors. &gt;= 0.</summary>
    public int MaxRetriesPerChunk { get; init; } = 2;

    /// <summary>Single pass of zeros, sample verification, TRIM afterwards (NIST "Clear").</summary>
    public static OverwriteOptions Default { get; } = new();

    /// <summary>Creates options with <paramref name="passes"/> passes of <paramref name="pattern"/>.</summary>
    public static OverwriteOptions Create(OverwritePattern pattern, int passes = 1, VerifyMode verify = VerifyMode.Sample) =>
        new() { Passes = Enumerable.Repeat(pattern, passes).ToArray(), Verify = verify };
}
