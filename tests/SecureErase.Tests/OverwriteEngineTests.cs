using SecureErase.Core;

namespace SecureErase.Tests;

public class OverwriteEngineTests
{
    private const int KiB = 1024;
    private const int MiB = 1024 * 1024;

    private static MethodAttempt Run(FakeRawDisk disk, OverwriteOptions options, out EraseLog log, ProgressList? progress = null,
        CancellationToken ct = default, int seed = 7)
    {
        log = new EraseLog();
        return new OverwriteEngine(null, new Random(seed)).Execute(disk, options, progress, log, ct);
    }

    private static OverwriteOptions Options(int chunk, VerifyMode verify = VerifyMode.Full, params OverwritePattern[] passes) => new()
    {
        ChunkSizeBytes = chunk,
        Verify = verify,
        Passes = passes.Length == 0 ? [OverwritePattern.Zeros] : passes,
        SampleCount = 4,
    };

    // ---- happy paths with odd geometries -----------------------------------------------------------------------

    [Theory]
    [InlineData(10 * MiB + 3 * 512, 512, 512, MiB)]          // last chunk is 1536 bytes
    [InlineData(4096 * 1001, 4096, 4096, 64 * KiB)]          // 4Kn, partial last chunk
    [InlineData(7 * 512, 512, 4096, 4096)]                   // 512e, disk smaller than one chunk and not a multiple of physical
    [InlineData(3 * MiB, 512, 4096, MiB)]                    // exact multiple of chunk
    [InlineData(512, 512, 512, 512)]                         // a single sector
    public void ZeroPass_OverwritesEveryByte(long length, int logical, int physical, int chunk)
    {
        var disk = new FakeRawDisk(length, logical, physical);
        disk.Fill(0xAB);

        var attempt = Run(disk, Options(chunk), out _);

        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(-1, disk.Data.AsSpan().IndexOfAnyExcept((byte)0));
        Assert.Equal(length, attempt.BytesWritten);
        Assert.Equal(length, disk.BytesAccepted);
        Assert.Equal(1, attempt.PassesCompleted);
        Assert.Equal(1, disk.FlushCalls);
        Assert.Equal(VerificationOutcome.Passed, attempt.Verification);
        Assert.Equal(TrimOutcome.Succeeded, attempt.Trim);
        Assert.Empty(attempt.UnwrittenRanges);
        Assert.True(attempt.DeviceStateChanged);
        Assert.False(attempt.BlocksFallback);
        Assert.Equal("", attempt.FailureMessage);
        Assert.Equal(length, disk.Trims.Sum(t => t.Length));
        Assert.Equal(0, disk.Trims[0].Offset);
    }

    [Fact]
    public void OnesPass_WritesFF()
    {
        var disk = new FakeRawDisk(300 * KiB);
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Full, OverwritePattern.Ones), out _);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(-1, disk.Data.AsSpan().IndexOfAnyExcept((byte)0xFF));
    }

    [Fact]
    public void MultiPass_RunsInOrder_FlushesEachPass_AndVerifiesTheLast()
    {
        var disk = new FakeRawDisk(2 * MiB + 512);
        disk.Fill(0x11);
        var attempt = Run(disk, Options(256 * KiB, VerifyMode.Full, OverwritePattern.Random, OverwritePattern.Ones, OverwritePattern.Zeros), out _);

        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(3, attempt.PassesCompleted);
        Assert.Equal(3, disk.FlushCalls);
        Assert.Equal(disk.Length * 3, attempt.BytesWritten);
        Assert.Equal(-1, disk.Data.AsSpan().IndexOfAnyExcept((byte)0));
    }

    [Fact]
    public void RandomLastPass_IsVerifiedAgainstRegeneratedStream_ThenHeadAndTailAreZeroed()
    {
        var disk = new FakeRawDisk(4 * MiB + 4096, 512, 4096);
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Full, OverwritePattern.Random), out _);

        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(VerificationOutcome.Passed, attempt.Verification);
        var data = disk.Data.AsSpan();
        Assert.Equal(-1, data[..MiB].IndexOfAnyExcept((byte)0));
        Assert.Equal(-1, data[^MiB..].IndexOfAnyExcept((byte)0));
        var middle = data[MiB..^MiB];
        Assert.True(middle.IndexOfAnyExcept((byte)0) >= 0);
        // Random data must not be a repeating chunk: two different chunks differ.
        Assert.False(middle[..(64 * KiB)].SequenceEqual(middle.Slice(64 * KiB, 64 * KiB)));
        Assert.Equal(2, disk.FlushCalls); // pass + after head/tail zeroing
    }

    [Fact]
    public void RandomLastPass_WithoutHeadTailZeroing_LeavesRandomEverywhere()
    {
        var disk = new FakeRawDisk(2 * MiB);
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Full, OverwritePattern.Random) with { ZeroHeadAndTailAfterRandom = false }, out _);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.True(disk.Data.AsSpan(0, 4096).IndexOfAnyExcept((byte)0) >= 0);
    }

    [Fact]
    public void RandomPass_HeadTailZeroFailure_IsWarningNotFailure()
    {
        var disk = new FakeRawDisk(4 * MiB);
        bool verifyStarted = false;
        var progress = new ProgressList { OnReport = p => verifyStarted |= p.Stage == EraseStage.Verifying };
        disk.WriteFault = (_, _) => verifyStarted ? 23 : null;
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Full, OverwritePattern.Random), out _, progress);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Single(attempt.CriticalWarnings);
    }

    // ---- bad sectors -----------------------------------------------------------------------------------------

    [Theory]
    [InlineData(512, 512)]
    [InlineData(512, 4096)]
    [InlineData(4096, 4096)]
    public void PersistentBadSector_IsIsolatedToOneLogicalSector_AndFailsTheErase(int logical, int physical)
    {
        long length = 64L * 4096 * 4;
        long bad = 5L * 4096 + (logical == 512 ? 3 * 512 : 0);
        var disk = new FakeRawDisk(length, logical, physical);
        disk.Fill(0x77);
        disk.WriteFault = (offset, len) => offset <= bad && bad < offset + len ? 23 : null;

        var attempt = Run(disk, Options(64 * KiB), out var log);

        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        var range = Assert.Single(attempt.UnwrittenRanges);
        Assert.Equal(new UnwrittenRange(bad, logical, 23), range);
        Assert.Equal(length - logical, attempt.BytesWritten);
        // Everything except the bad sector was overwritten.
        var data = disk.Data.AsSpan();
        Assert.Equal(-1, data[..(int)bad].IndexOfAnyExcept((byte)0));
        Assert.Equal(-1, data[(int)(bad + logical)..].IndexOfAnyExcept((byte)0));
        Assert.Equal(-1, data.Slice((int)bad, logical).IndexOfAnyExcept((byte)0x77));
        Assert.Equal(TrimOutcome.Skipped, attempt.Trim);
        Assert.Equal(VerificationOutcome.NotRequested, attempt.Verification);
        Assert.Empty(disk.Trims);
        Assert.Contains(log.Entries, e => e.Level == EraseLogLevel.Error);
        Assert.NotEqual("", attempt.FailureMessage);
    }

    [Fact]
    public void AdjacentBadSectors_AreMergedIntoOneRange()
    {
        var disk = new FakeRawDisk(MiB);
        disk.WriteFault = (offset, len) => offset < 8192 + 1536 && 8192 < offset + len ? 27 : null;
        var attempt = Run(disk, Options(64 * KiB), out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal([new UnwrittenRange(8192, 1536, 27)], attempt.UnwrittenRanges);
    }

    [Fact]
    public void TransientWriteError_IsRetried_AndSucceeds()
    {
        var disk = new FakeRawDisk(MiB);
        int failures = 0;
        disk.WriteFault = (offset, _) => offset == 128 * KiB && failures++ < 2 ? 1117 : null;
        var attempt = Run(disk, Options(64 * KiB) with { MaxRetriesPerChunk = 2 }, out var log);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Empty(attempt.UnwrittenRanges);
        Assert.Contains(log.Entries, e => e.Step == "overwrite.write.error" && e.Status!.Win32Error == 1117);
    }

    [Fact]
    public void ZeroRetries_StillSubdivides()
    {
        var disk = new FakeRawDisk(MiB);
        disk.WriteFault = (offset, len) => offset <= 512 && 512 < offset + len ? 23 : null;
        var attempt = Run(disk, Options(64 * KiB) with { MaxRetriesPerChunk = 0 }, out _);
        Assert.Equal([new UnwrittenRange(512, 512, 23)], attempt.UnwrittenRanges);
    }

    [Fact]
    public void BadSectorInEarlierPassOnly_DoesNotFail_ButIsLogged()
    {
        var disk = new FakeRawDisk(MiB);
        disk.WriteFault = (offset, len) => disk.FlushCalls == 0 && offset <= 4096 && 4096 < offset + len ? 23 : null;
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Full, OverwritePattern.Ones, OverwritePattern.Zeros), out var log);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Empty(attempt.UnwrittenRanges);
        Assert.Contains(log.Entries, e => e.Step == "overwrite.pass.done" && e.Level == EraseLogLevel.Error);
    }

    [Theory]
    [InlineData(55, true)]    // device gone
    [InlineData(1167, true)]
    [InlineData(21, true)]
    [InlineData(5, false)]    // access denied
    [InlineData(19, false)]   // write protected
    public void FatalWriteError_AbortsAtOnce(int win32, bool deviceGone)
    {
        var disk = new FakeRawDisk(4 * MiB);
        disk.WriteFault = (offset, _) => offset >= MiB ? win32 : null;
        var attempt = Run(disk, Options(256 * KiB), out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(win32, attempt.Status!.Win32Error);
        Assert.Equal(deviceGone, attempt.BlocksFallback);
        Assert.Equal(5, disk.WriteCalls); // 4 good chunks + the failing one: no retry, no subdivision
        Assert.True(attempt.DeviceStateChanged);
        Assert.Equal(0, attempt.PassesCompleted);
        Assert.Equal(TrimOutcome.Skipped, attempt.Trim);
    }

    [Fact]
    public void FlushFailure_FailsTheErase()
    {
        var disk = new FakeRawDisk(MiB) { FlushError = 1117 };
        var attempt = Run(disk, Options(64 * KiB), out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(0, attempt.PassesCompleted);
        Assert.Equal(1117, attempt.Status!.Win32Error);
        Assert.Equal(VerificationOutcome.NotRequested, attempt.Verification);
    }

    // ---- cancellation ----------------------------------------------------------------------------------------

    [Fact]
    public void CancelBeforeStart_WritesNothing()
    {
        var disk = new FakeRawDisk(MiB);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var attempt = Run(disk, Options(64 * KiB), out _, ct: cts.Token);
        Assert.Equal(AttemptOutcome.Canceled, attempt.Outcome);
        Assert.False(attempt.DeviceStateChanged);
        Assert.Equal(0, disk.WriteCalls);
    }

    [Fact]
    public void CancelMidPass_StopsBetweenChunks_AndReportsPartialState()
    {
        var disk = new FakeRawDisk(4 * MiB);
        disk.Fill(0x55);
        using var cts = new CancellationTokenSource();
        disk.OnWrite = (offset, _) => { if (offset == MiB) cts.Cancel(); };
        var attempt = Run(disk, Options(256 * KiB), out _, ct: cts.Token);

        Assert.Equal(AttemptOutcome.Canceled, attempt.Outcome);
        Assert.True(attempt.DeviceStateChanged);
        Assert.Equal(5, disk.WriteCalls);
        Assert.Equal(5 * 256 * KiB, attempt.BytesWritten);
        Assert.Equal(0, attempt.PassesCompleted);
        Assert.Equal(0, disk.FlushCalls);
        Assert.Equal(0x55, disk.Data[^1]);
        Assert.Equal(TrimOutcome.Skipped, attempt.Trim);
    }

    [Fact]
    public void CancelDuringVerification_IsCanceledNotSuccess()
    {
        var disk = new FakeRawDisk(2 * MiB);
        using var cts = new CancellationTokenSource();
        disk.ReadFault = (offset, _) => { if (offset >= MiB) cts.Cancel(); return null; };
        var attempt = Run(disk, Options(256 * KiB), out _, ct: cts.Token);
        Assert.Equal(AttemptOutcome.Canceled, attempt.Outcome);
        Assert.True(attempt.DeviceStateChanged);
    }

    // ---- verification ----------------------------------------------------------------------------------------

    [Theory]
    [InlineData(OverwritePattern.Zeros)]
    [InlineData(OverwritePattern.Ones)]
    [InlineData(OverwritePattern.Random)]
    public void FullVerify_DetectsSilentlyDroppedWrite(OverwritePattern pattern)
    {
        var disk = new FakeRawDisk(2 * MiB);
        disk.Fill(0x5A);
        long bad = 1 * MiB + 64 * KiB;
        disk.DropWrite = (offset, len) => offset == bad;

        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Full, pattern), out _);

        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(VerificationOutcome.Failed, attempt.Verification);
        Assert.Equal([new UnwrittenRange(bad, 64 * KiB, 0)], attempt.UnwrittenRanges);
        Assert.Equal(TrimOutcome.Skipped, attempt.Trim);
        Assert.Empty(disk.Trims);
    }

    [Fact]
    public void Verify_DetectsSingleCorruptByte_AndReportsOnlyThatSector()
    {
        var disk = new FakeRawDisk(MiB);
        bool corrupted = false;
        disk.ReadFault = (_, _) =>
        {
            if (!corrupted) { disk.Data[300 * KiB + 513] ^= 0x01; corrupted = true; }
            return null;
        };
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Full, OverwritePattern.Random) with { ZeroHeadAndTailAfterRandom = false }, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal([new UnwrittenRange(300 * KiB + 512, 512, 0)], attempt.UnwrittenRanges);
    }

    [Fact]
    public void SampleVerify_AlwaysReadsFirstAndLastChunk_PlusRequestedSamples()
    {
        var disk = new FakeRawDisk(100L * 64 * KiB + 512);
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Sample) with { SampleCount = 10 }, out _);

        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(VerificationOutcome.Passed, attempt.Verification);
        Assert.Equal(12, disk.Reads.Count);
        Assert.Equal((0L, 64 * KiB), disk.Reads[0]);
        Assert.Equal((100L * 64 * KiB, 512), disk.Reads[^1]);
        Assert.Equal(disk.Reads.Count, disk.Reads.Select(r => r.Offset).Distinct().Count());
        Assert.All(disk.Reads, r => Assert.Equal(0, r.Offset % (64 * KiB)));
    }

    [Fact]
    public void SampleVerify_DetectsCorruptionInLastPartialChunk()
    {
        var disk = new FakeRawDisk(50L * 64 * KiB + 1024);
        disk.Fill(0x33);
        disk.DropWrite = (offset, _) => offset == 50L * 64 * KiB;
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Sample) with { SampleCount = 0 }, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(VerificationOutcome.Failed, attempt.Verification);
    }

    [Fact]
    public void SampleCountLargerThanDisk_ReadsEverythingOnce()
    {
        var disk = new FakeRawDisk(5 * 64 * KiB);
        Run(disk, Options(64 * KiB, VerifyMode.Sample) with { SampleCount = 64 }, out _);
        Assert.Equal(5, disk.Reads.Count);
    }

    [Fact]
    public void VerifyReadError_FailsWithWin32Code_NarrowedToTheUnreadableSector()
    {
        var disk = new FakeRawDisk(MiB);
        long bad = (128 * KiB) + 4096;
        disk.ReadFault = (offset, len) => offset <= bad && bad < offset + len ? 23 : null;
        var attempt = Run(disk, Options(64 * KiB), out var log);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(VerificationOutcome.Failed, attempt.Verification);
        // Only the sector that stays unreadable is reported, not the whole 64 KiB chunk.
        Assert.Equal([new UnwrittenRange(bad, 512, 23)], attempt.UnwrittenRanges);
        Assert.Contains(log.Entries, e => e.Step == "overwrite.verify.read-error");
        // Verification continued over the rest of the disk: every chunk was read at least once.
        Assert.Equal(16, disk.Reads.Select(r => r.Offset / (64 * KiB)).Distinct().Count());
    }

    [Fact]
    public void VerifyTransientReadError_IsRetried_AndDoesNotFailTheErase()
    {
        var disk = new FakeRawDisk(MiB);
        int failures = 0;
        disk.ReadFault = (offset, _) => offset == 128 * KiB && failures++ < 2 ? 121 : null;
        var attempt = Run(disk, Options(64 * KiB), out _);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(VerificationOutcome.Passed, attempt.Verification);
        Assert.Empty(attempt.UnwrittenRanges);
        Assert.Equal(18, disk.Reads.Count); // 16 chunks + 2 retries
    }

    [Fact]
    public void VerifyRead_MismatchInAReadablePartOfAFailingChunk_IsStillFound()
    {
        var disk = new FakeRawDisk(MiB);
        long bad = 8 * 512;
        disk.ReadFault = (offset, len) => offset <= bad && bad < offset + len ? 23 : null;
        disk.DropWrite = (offset, len) => offset <= 32 * KiB && 32 * KiB < offset + len; // lying disk in the same chunk
        disk.Fill(0xAA);
        var attempt = Run(disk, Options(64 * KiB), out _);
        Assert.Equal(VerificationOutcome.Failed, attempt.Verification);
        Assert.Contains(new UnwrittenRange(bad, 512, 23), attempt.UnwrittenRanges);
        Assert.Contains(attempt.UnwrittenRanges, r => r.Win32Error == 0 && r.Offset == 0);
    }

    [Fact]
    public void VerifyReadStorm_IsBounded_AndFails()
    {
        var disk = new FakeRawDisk(4 * MiB);
        disk.ReadFault = (_, _) => 1117;
        var attempt = Run(disk, Options(64 * KiB), out _);
        Assert.Equal(VerificationOutcome.Failed, attempt.Verification);
        Assert.Equal(4L * MiB, attempt.UnwrittenRanges.Sum(r => r.Length));
        // 8 chunks are narrowed down to sectors (3 + 2 * 127 reads each), the other 56 cost 3 reads each.
        Assert.Equal((8 * (3 + 254)) + (56 * 3), disk.Reads.Count);
    }

    [Fact]
    public void WriteErrorStorm_StopsSubdividing_ThenAborts_InsteadOfWritingSectorBySectorForever()
    {
        var disk = new FakeRawDisk(16 * MiB, sparse: true);
        disk.WriteFault = (offset, _) => offset >= 64 * KiB ? 1117 : null;
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Full, OverwritePattern.Ones, OverwritePattern.Zeros, OverwritePattern.Zeros), out var log);

        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.False(attempt.BlocksFallback);
        Assert.Equal(1117, attempt.Status!.Win32Error);
        Assert.Equal(0, attempt.PassesCompleted);
        Assert.Equal(0, disk.FlushCalls); // aborted inside the first pass: the later passes never ran
        Assert.Equal(64 * KiB, attempt.BytesWritten);
        // 1 good chunk, 8 chunks with sector-level recovery (3 + 2 * 127 writes), 56 chunks with 3 writes, then abort.
        Assert.Equal(1 + (OverwriteEngine.SubdivisionStormChunks * (3 + 254))
            + ((OverwriteEngine.MaxConsecutiveFailedChunks - OverwriteEngine.SubdivisionStormChunks) * 3), disk.WriteCalls);
        Assert.Contains(log.Entries, e => e.Step == "overwrite.write.storm");
        Assert.Contains(log.Entries, e => e.Step == "overwrite.abort");
    }

    [Fact]
    public void ScatteredBadSectors_AreNotAStorm_EverythingElseIsStillOverwritten()
    {
        var disk = new FakeRawDisk(8 * MiB);
        disk.Fill(0x77);
        // One bad sector in every 64 KiB chunk: 128 failing chunks in a row, but each accepts all other sectors.
        disk.WriteFault = (offset, len) => (offset % (64 * KiB)) == 0 || offset / (64 * KiB) != (offset + len - 1) / (64 * KiB) ? 23 : null;
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.None), out _);

        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(128, attempt.UnwrittenRanges.Count);
        Assert.All(attempt.UnwrittenRanges, r => Assert.Equal(512, r.Length));
        Assert.Equal((8L * MiB) - (128 * 512), attempt.BytesWritten);
        Assert.Equal(0, attempt.PassesCompleted); // a pass with unwritten ranges is not a completed pass
    }

    [Fact]
    public void EarlierPassWithUnwrittenRanges_IsNotCountedAsCompleted()
    {
        var disk = new FakeRawDisk(MiB);
        disk.WriteFault = (offset, len) => disk.FlushCalls == 0 && offset <= 4096 && 4096 < offset + len ? 23 : null;
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Full, OverwritePattern.Ones, OverwritePattern.Zeros), out _);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome); // the final pass wrote and verified everything
        Assert.Equal(1, attempt.PassesCompleted);
    }

    [Fact]
    public void VerifyDeviceGone_Aborts()
    {
        var disk = new FakeRawDisk(MiB);
        disk.ReadFault = (offset, _) => offset == 128 * KiB ? 1167 : null;
        var attempt = Run(disk, Options(64 * KiB), out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        Assert.Equal(3, disk.Reads.Count);
    }

    [Fact]
    public void VerifyNone_DoesNotRead_AndReportsNotRequested()
    {
        var disk = new FakeRawDisk(MiB);
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.None), out _);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(VerificationOutcome.NotRequested, attempt.Verification);
        Assert.Empty(disk.Reads);
    }

    // ---- TRIM ------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(1, TrimOutcome.NotSupported)]
    [InlineData(50, TrimOutcome.NotSupported)]
    [InlineData(1117, TrimOutcome.Failed)]
    public void TrimRejection_IsReportedButNeverFailsTheErase(int win32, TrimOutcome expected)
    {
        var disk = new FakeRawDisk(MiB) { TrimError = win32 };
        var attempt = Run(disk, Options(64 * KiB), out var log);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(expected, attempt.Trim);
        Assert.Contains(log.Entries, e => e.Step == "overwrite.trim" && e.Level == EraseLogLevel.Warning && e.Status!.Win32Error == win32);
    }

    [Fact]
    public void TrimDisabled_IsNotRequested()
    {
        var disk = new FakeRawDisk(MiB);
        var attempt = Run(disk, Options(64 * KiB) with { TrimAfter = false }, out _);
        Assert.Equal(TrimOutcome.NotRequested, attempt.Trim);
        Assert.Empty(disk.Trims);
    }

    [Fact]
    public void Trim_IsSplitIntoRangesOfAtMostOneGiB_CoveringTheWholeDisk()
    {
        long length = (2L << 30) + (300L * MiB) + 4096;
        var disk = new FakeRawDisk(length, 4096, 4096, sparse: true);
        var attempt = Run(disk, Options(64 * MiB, VerifyMode.None), out _);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(length, disk.BytesAccepted);
        Assert.Equal([(0L, 1L << 30), (1L << 30, 1L << 30), (2L << 30, (300L * MiB) + 4096)], disk.Trims);
    }

    [Fact]
    public void CancelDuringTrim_KeepsSuccess_AndSkipsTheRest()
    {
        var disk = new FakeRawDisk(MiB);
        using var cts = new CancellationTokenSource();
        bool trimStage = false;
        var progress = new ProgressList { OnReport = p => { if (p.Stage == EraseStage.Trimming && !trimStage) { trimStage = true; cts.Cancel(); } } };
        var attempt = Run(disk, Options(64 * KiB), out _, progress, cts.Token);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(TrimOutcome.Skipped, attempt.Trim);
    }

    // ---- option validation / odd disks -------------------------------------------------------------------------

    [Fact]
    public void InvalidOptions_AreRefusedWithoutIo()
    {
        var engine = new OverwriteEngine();
        var ok = OverwriteOptions.Default;
        Assert.True(engine.ValidateOptions(ok, 100 * MiB, 512, 4096).Allowed);
        Assert.False(engine.ValidateOptions(ok with { ChunkSizeBytes = 0 }, 100 * MiB, 512, 512).Allowed);
        Assert.False(engine.ValidateOptions(ok with { ChunkSizeBytes = 6 * KiB }, 100 * MiB, 512, 4096).Allowed);
        Assert.False(engine.ValidateOptions(ok with { ChunkSizeBytes = OverwriteOptions.MaxChunkSizeBytes + 4096 }, 100 * MiB, 512, 4096).Allowed);
        Assert.False(engine.ValidateOptions(ok with { Passes = [] }, 100 * MiB, 512, 512).Allowed);
        Assert.False(engine.ValidateOptions(OverwriteOptions.Create(OverwritePattern.Zeros, 36), 100 * MiB, 512, 512).Allowed);
        Assert.True(engine.ValidateOptions(OverwriteOptions.Create(OverwritePattern.Zeros, 35), 100 * MiB, 512, 512).Allowed);
        Assert.False(engine.ValidateOptions(ok with { Passes = [(OverwritePattern)99] }, 100 * MiB, 512, 512).Allowed);
        Assert.False(engine.ValidateOptions(ok with { Verify = (VerifyMode)99 }, 100 * MiB, 512, 512).Allowed);
        Assert.False(engine.ValidateOptions(ok with { SampleCount = -1 }, 100 * MiB, 512, 512).Allowed);
        Assert.False(engine.ValidateOptions(ok with { MaxRetriesPerChunk = -1 }, 100 * MiB, 512, 512).Allowed);
        Assert.False(engine.ValidateOptions(ok, 0, 512, 512).Allowed);
        Assert.False(engine.ValidateOptions(ok, 100 * MiB, 0, 512).Allowed);
        Assert.False(engine.ValidateOptions(ok, 100 * MiB, 4096, 512).Allowed);
        Assert.Equal(SafetyViolation.InvalidOptions, engine.ValidateOptions(ok with { ChunkSizeBytes = 100 }, 100 * MiB, 512, 512).Violation);

        var disk = new FakeRawDisk(MiB, 512, 4096);
        var attempt = Run(disk, Options(6 * KiB), out _);
        Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
        Assert.False(attempt.DeviceStateChanged);
        Assert.Equal(0, disk.WriteCalls);
    }

    [Fact]
    public void LengthNotMultipleOfSector_IsFailureNotSilentSuccess()
    {
        var disk = new FakeRawDisk(MiB + 100);
        var attempt = Run(disk, Options(64 * KiB), out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(MiB, attempt.BytesWritten);
        Assert.Contains("100", attempt.FailureMessage);
    }

    [Fact]
    public void UnexpectedException_BecomesFailedAttempt()
    {
        var disk = new FakeRawDisk(MiB);
        disk.OnWrite = (offset, _) => { if (offset > 0) throw new InvalidOperationException("boom"); };
        var attempt = Run(disk, Options(64 * KiB), out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Contains("boom", attempt.FailureMessage);
    }

    // ---- progress --------------------------------------------------------------------------------------------

    [Fact]
    public void Progress_IsMonotonic_CoversAllStages_AndNeverTerminal()
    {
        var disk = new FakeRawDisk(2 * MiB);
        var progress = new ProgressList();
        var attempt = Run(disk, Options(64 * KiB, VerifyMode.Full, OverwritePattern.Ones, OverwritePattern.Zeros), out _, progress);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);

        var items = progress.Items;
        Assert.DoesNotContain(items, p => p.IsTerminal);
        Assert.Contains(items, p => p.Stage == EraseStage.Overwriting && p.PassNumber == 1 && p.PassCount == 2);
        Assert.Contains(items, p => p.Stage == EraseStage.Overwriting && p.PassNumber == 2 && p.BytesDone == disk.Length && p.Percent == 100);
        Assert.Contains(items, p => p.Stage == EraseStage.Verifying && p.Percent == 100 && p.OverallPercent == 100);
        Assert.Contains(items, p => p.Stage == EraseStage.Trimming);
        Assert.All(items, p => Assert.Equal(EraseMethod.Overwrite, p.Method));
        Assert.All(items, p => Assert.False(string.IsNullOrEmpty(p.Message)));
        double last = 0;
        foreach (var p in items)
        {
            Assert.NotNull(p.OverallPercent);
            Assert.True(p.OverallPercent >= last, "overall progress went backwards");
            last = p.OverallPercent!.Value;
        }
        Assert.InRange(items.First(p => p.Stage == EraseStage.Verifying).OverallPercent!.Value, 66, 67);
    }

    [Fact]
    public void ProgressTracker_ThrottlesAndComputesSpeedAndEta()
    {
        var time = new ManualTimeProvider();
        var sink = new ProgressList();
        var tracker = new ProgressTracker(time, sink, 1000 * MiB);

        Assert.True(tracker.Report(EraseStage.Overwriting, EraseMethod.Overwrite, 1, 1, 0, 1000 * MiB, "a"));
        Assert.False(tracker.Report(EraseStage.Overwriting, EraseMethod.Overwrite, 1, 1, 1, 1000 * MiB, "b"));
        time.Advance(TimeSpan.FromMilliseconds(100));
        Assert.False(tracker.Report(EraseStage.Overwriting, EraseMethod.Overwrite, 1, 1, 1, 1000 * MiB, "c"));
        Assert.True(tracker.Report(EraseStage.Overwriting, EraseMethod.Overwrite, 1, 1, 1, 1000 * MiB, "forced", force: true));
        Assert.Null(tracker.EstimatedRemaining);

        time.Advance(TimeSpan.FromSeconds(2));
        tracker.Advance(200 * MiB);
        Assert.InRange(tracker.BytesPerSecond, 95.0 * MiB, 100.0 * MiB);
        Assert.Equal(20, tracker.OverallPercent!.Value, 3);
        Assert.InRange(tracker.EstimatedRemaining!.Value.TotalSeconds, 8, 8.5);
        Assert.True(tracker.Report(EraseStage.Overwriting, EraseMethod.Overwrite, 1, 1, 200 * MiB, 1000 * MiB, "d"));
        var lastItem = sink.Items[^1];
        Assert.Equal(20, lastItem.Percent!.Value, 3);
        Assert.True(lastItem.BytesPerSecond > 0);
        Assert.Equal(3, sink.Items.Count);
        Assert.Null(new ProgressTracker(time, null, 0).OverallPercent);
    }

    // ---- pattern generator -----------------------------------------------------------------------------------

    [Fact]
    public void RandomGenerator_IsSeekable_Keyed_AndNotTrivial()
    {
        var key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        using var a = PatternGenerator.CreateRandom(key);
        using var b = PatternGenerator.CreateRandom(key);
        using var other = PatternGenerator.CreateRandom(new byte[32]);

        var whole = new byte[8192];
        a.Fill(4096, whole);
        var part = new byte[1024];
        b.Fill(4096 + 2048, part);
        Assert.True(whole.AsSpan(2048, 1024).SequenceEqual(part));

        var different = new byte[8192];
        other.Fill(4096, different);
        Assert.False(whole.AsSpan().SequenceEqual(different));

        var elsewhere = new byte[8192];
        a.Fill(0, elsewhere);
        Assert.False(whole.AsSpan().SequenceEqual(elsewhere));
        Assert.True(whole.Distinct().Count() > 200);

        Assert.Throws<ArgumentException>(() => a.Fill(8, new byte[16]));
        Assert.Throws<ArgumentException>(() => a.Fill(0, new byte[15]));
    }

    [Fact]
    public void RandomGenerator_UsesFreshKeyPerInstance()
    {
        using var a = PatternGenerator.Create(OverwritePattern.Random);
        using var b = PatternGenerator.Create(OverwritePattern.Random);
        var x = new byte[64];
        var y = new byte[64];
        a.Fill(0, x);
        b.Fill(0, y);
        Assert.False(x.AsSpan().SequenceEqual(y));
    }

    [Fact]
    public void ConstantGenerators_Fill()
    {
        using var zeros = PatternGenerator.Create(OverwritePattern.Zeros);
        using var ones = PatternGenerator.Create(OverwritePattern.Ones);
        var buffer = new byte[100];
        ones.Fill(3, buffer);
        Assert.All(buffer, v => Assert.Equal(0xFF, v));
        zeros.Fill(3, buffer);
        Assert.All(buffer, v => Assert.Equal(0, v));
    }
}
