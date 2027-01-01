using System.Security.Cryptography;

namespace SecureErase.Core;

/// <summary>One block sampled before a firmware erase.</summary>
/// <param name="Offset">Byte offset of the block.</param>
/// <param name="Length">Block length in bytes.</param>
/// <param name="Readable">False when the block could not be read before the erase.</param>
/// <param name="Informative">True when the block held non-uniform data (not all bytes equal), i.e. data whose survival
/// can be detected. Blank (all-zero / all-FFh) blocks prove nothing.</param>
/// <param name="Hash">SHA-256 of the pre-erase content; empty when unreadable.</param>
public sealed record FirmwareSample(long Offset, int Length, bool Readable, bool Informative, byte[] Hash);

/// <summary>Pre-erase samples of a disk.</summary>
public sealed record FirmwareBaseline(IReadOnlyList<FirmwareSample> Samples)
{
    /// <summary>Number of samples whose survival would be detectable.</summary>
    public int InformativeCount => Samples.Count(s => s.Readable && s.Informative);
}

/// <summary>Result of the post-erase read-back check.</summary>
/// <param name="Outcome">Passed / Failed / Inconclusive / NotRequested.</param>
/// <param name="Changed">Informative samples whose content changed.</param>
/// <param name="Unchanged">Informative samples whose content is IDENTICAL after the erase (evidence of failure).</param>
/// <param name="Unreadable">Samples (or, in full mode, chunks) that could not be read after the erase.</param>
/// <param name="WholeDiskZero">Full mode only: whether every byte read back as zero; null otherwise.</param>
/// <param name="Message">Korean explanation.</param>
public sealed record FirmwareVerification(VerificationOutcome Outcome, int Changed, int Unchanged, int Unreadable, bool? WholeDiskZero, string Message);

/// <summary>
/// Before/after sample check for firmware erases. A firmware erase destroys data without the tool ever seeing it, so
/// the only independent evidence is: blocks that held recognizable data before must not read back identical afterwards.
/// </summary>
public static class FirmwareVerifier
{
    public const int DefaultSampleCount = 64;
    public const int SampleBlockBytes = 64 * 1024;
    private const int FullReadChunkBytes = 4 * 1024 * 1024;

    /// <summary>Reads the first block, the last block and <paramref name="sampleCount"/> random blocks. Never throws
    /// for read errors (the sample is recorded as unreadable).</summary>
    public static FirmwareBaseline Capture(IRawDisk disk, IEraseLog log, int sampleCount = DefaultSampleCount, Random? random = null)
    {
        ArgumentNullException.ThrowIfNull(disk);
        int logical = disk.LogicalSectorSize;
        int physical = disk.PhysicalSectorSize;
        long length = disk.Length - (disk.Length % logical);
        var samples = new List<FirmwareSample>();
        if (length <= 0) return new FirmwareBaseline(samples);

        int block = Math.Max(physical, SampleBlockBytes / physical * physical);
        if (block > length) block = (int)length;
        long blockCount = Math.Max(1, length / block);

        var indexes = new SortedSet<long> { 0, blockCount - 1 };
        random ??= Random.Shared;
        long target = Math.Min(blockCount, sampleCount + 2L);
        if (target >= blockCount)
            for (long i = 0; i < blockCount; i++) indexes.Add(i);
        else
            while (indexes.Count < target) indexes.Add(random.NextInt64(blockCount));

        using var buffer = new AlignedBuffer(block, Alignment(physical));
        foreach (long index in indexes)
        {
            long offset = index * block;
            try
            {
                disk.ReadAt(offset, buffer.Span);
                bool informative = buffer.Span.IndexOfAnyExcept(buffer.Span[0]) >= 0;
                samples.Add(new FirmwareSample(offset, block, true, informative, SHA256.HashData(buffer.Span)));
            }
            catch (Win32IoException ex)
            {
                samples.Add(new FirmwareSample(offset, block, false, false, []));
                log.Warn("verify.baseline.read-error", Strings.VerifyReadError(offset, block, ex.Win32ErrorCode), null,
                    DeviceStatus.FromWin32(ex.Win32ErrorCode));
            }
        }
        var baseline = new FirmwareBaseline(samples);
        log.Info("verify.baseline", Strings.BaselineCaptured(samples.Count, baseline.InformativeCount));
        return baseline;
    }

    /// <summary>
    /// Re-reads the samples. Failed when any informative sample is unchanged. Passed when at least one informative
    /// sample changed and none is unchanged (in Full mode additionally: the whole disk was readable; a disk that reads
    /// back entirely as zeros also passes). Inconclusive otherwise (blank disk before the erase, or blocks unreadable
    /// after the erase, which the ATA / NVMe specifications permit after crypto / block erase).
    /// </summary>
    /// <exception cref="OperationCanceledException">Canceled.</exception>
    public static FirmwareVerification Verify(IRawDisk disk, FirmwareBaseline baseline, VerifyMode mode, IEraseLog log,
        CancellationToken cancellationToken, Action<long, long>? onProgress = null)
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentNullException.ThrowIfNull(baseline);
        if (mode == VerifyMode.None)
            return new FirmwareVerification(VerificationOutcome.NotRequested, 0, 0, 0, null, "");

        int physical = disk.PhysicalSectorSize;
        int changed = 0, unchanged = 0, unreadable = 0;
        int maxBlock = baseline.Samples.Count == 0 ? physical : baseline.Samples.Max(s => s.Length);
        using (var buffer = new AlignedBuffer(maxBlock, Alignment(physical)))
        {
            foreach (var sample in baseline.Samples)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!sample.Readable || !sample.Informative) continue;
                var span = buffer.Span[..sample.Length];
                try
                {
                    disk.ReadAt(sample.Offset, span);
                }
                catch (Win32IoException ex)
                {
                    unreadable++;
                    log.Warn("verify.firmware.read-error", Strings.VerifyReadError(sample.Offset, sample.Length, ex.Win32ErrorCode), null,
                        DeviceStatus.FromWin32(ex.Win32ErrorCode));
                    continue;
                }
                if (SHA256.HashData(span).AsSpan().SequenceEqual(sample.Hash))
                {
                    unchanged++;
                    log.Error("verify.firmware.unchanged", Strings.FirmwareSampleUnchanged(sample.Offset));
                }
                else
                {
                    changed++;
                }
            }
        }

        bool? wholeZero = null;
        int fullUnreadable = 0;
        if (mode == VerifyMode.Full && unchanged == 0)
            wholeZero = ReadWholeDisk(disk, log, cancellationToken, onProgress, out fullUnreadable);
        unreadable += fullUnreadable;

        VerificationOutcome outcome;
        string message;
        if (unchanged > 0)
        {
            outcome = VerificationOutcome.Failed;
            message = Strings.FirmwareVerifyFailed(unchanged);
        }
        else if (mode == VerifyMode.Full && fullUnreadable > 0)
        {
            outcome = VerificationOutcome.Inconclusive;
            message = Strings.FirmwareVerifyUnreadable(unreadable);
        }
        else if (changed > 0 || wholeZero == true)
        {
            outcome = VerificationOutcome.Passed;
            message = Strings.FirmwareVerifyPassed(changed);
        }
        else
        {
            outcome = VerificationOutcome.Inconclusive;
            message = unreadable > 0 ? Strings.FirmwareVerifyUnreadable(unreadable) : Strings.FirmwareVerifyBlankBaseline;
        }

        var result = new FirmwareVerification(outcome, changed, unchanged, unreadable, wholeZero, message);
        if (outcome == VerificationOutcome.Failed) log.Error("verify.firmware", message);
        else if (outcome == VerificationOutcome.Inconclusive) log.Warn("verify.firmware", message);
        else log.Info("verify.firmware", message);
        return result;
    }

    private static bool ReadWholeDisk(IRawDisk disk, IEraseLog log, CancellationToken ct, Action<long, long>? onProgress, out int unreadable)
    {
        unreadable = 0;
        int logical = disk.LogicalSectorSize;
        int physical = disk.PhysicalSectorSize;
        long length = disk.Length - (disk.Length % logical);
        int chunk = Math.Max(physical, FullReadChunkBytes / physical * physical);
        bool allZero = true;
        using var buffer = new AlignedBuffer(chunk, Alignment(physical));
        for (long offset = 0; offset < length;)
        {
            ct.ThrowIfCancellationRequested();
            int len = (int)Math.Min(chunk, length - offset);
            var span = buffer.Span[..len];
            try
            {
                disk.ReadAt(offset, span);
                if (allZero && span.IndexOfAnyExcept((byte)0) >= 0) allZero = false;
            }
            catch (Win32IoException ex)
            {
                if (unreadable == 0)
                    log.Warn("verify.firmware.read-error", Strings.VerifyReadError(offset, len, ex.Win32ErrorCode), null,
                        DeviceStatus.FromWin32(ex.Win32ErrorCode));
                unreadable++;
                allZero = false;
                if (ex.IsDeviceGone) break;
            }
            offset += len;
            onProgress?.Invoke(offset, length);
        }
        return allZero;
    }

    private static int Alignment(int physical)
    {
        int alignment = 4096;
        while (alignment < physical) alignment <<= 1;
        return alignment;
    }
}
