namespace SecureErase.Core;

/// <summary>
/// Whole-drive software overwrite: N passes over [0, Length), flush after every pass, read-back verification of the
/// last pass, optional head/tail zeroing after a random pass, best-effort TRIM.
/// <para>Success is only reported when every byte of the final pass was accepted by the OS, every pass was flushed,
/// and the requested verification passed.</para>
/// </summary>
public sealed class OverwriteEngine : IOverwriteEngine
{
    /// <summary>Largest TRIM range issued at once (1 GiB), so progress and cancellation stay responsive.</summary>
    public const long TrimRangeBytes = 1L << 30;

    /// <summary>After this many consecutive chunks in which not a single byte was accepted, a failing chunk is no
    /// longer subdivided down to sectors (about 2 writes per sector); it is retried as a whole and recorded as
    /// unwritten. Sector-level recovery resumes as soon as any write succeeds again.</summary>
    public const int SubdivisionStormChunks = 8;

    /// <summary>After this many consecutive chunks in which not a single byte was accepted, the overwrite is aborted:
    /// the device has stopped accepting writes without reporting that it is gone.</summary>
    public const int MaxConsecutiveFailedChunks = 64;

    /// <summary>Number of verification chunks whose read errors are subdivided to find the unreadable sectors; after
    /// that a chunk that stays unreadable is recorded as a whole (verification has already failed by then).</summary>
    public const int VerifySubdivisionBudget = 8;

    private readonly TimeProvider _time;
    private readonly Random? _sampleRandom;

    public OverwriteEngine(TimeProvider? timeProvider = null) : this(timeProvider, null) { }

    /// <summary>Test constructor: <paramref name="sampleRandom"/> makes the sample offsets deterministic.</summary>
    public OverwriteEngine(TimeProvider? timeProvider, Random? sampleRandom)
    {
        _time = timeProvider ?? TimeProvider.System;
        _sampleRandom = sampleRandom;
    }

    public SafetyCheckResult ValidateOptions(OverwriteOptions options, long diskLength, int logicalSectorSize, int physicalSectorSize) =>
        Validate(options, diskLength, logicalSectorSize, physicalSectorSize);

    /// <summary>Pure validation shared with <see cref="SafetyPolicy"/>.</summary>
    public static SafetyCheckResult Validate(OverwriteOptions? options, long diskLength, int logicalSectorSize, int physicalSectorSize)
    {
        static SafetyCheckResult Bad(string message) => SafetyCheckResult.Refuse(SafetyViolation.InvalidOptions, message);

        if (options is null) return Bad(Strings.OptionsMissing);
        if (logicalSectorSize <= 0 || physicalSectorSize < logicalSectorSize || physicalSectorSize % logicalSectorSize != 0
            || diskLength < logicalSectorSize)
            return Bad(Strings.InvalidDisk);
        if (options.Passes is null || options.Passes.Count < 1 || options.Passes.Count > OverwriteOptions.MaxPasses)
            return Bad(Strings.OptionsPassCount(OverwriteOptions.MaxPasses));
        if (options.Passes.Any(p => !Enum.IsDefined(p))) return Bad(Strings.OptionsUnknownPattern);
        if (!Enum.IsDefined(options.Verify)) return Bad(Strings.OptionsUnknownVerify);
        if (options.SampleCount < 0) return Bad(Strings.OptionsSampleCount);
        if (options.MaxRetriesPerChunk < 0) return Bad(Strings.OptionsRetries);
        if (options.ChunkSizeBytes <= 0 || options.ChunkSizeBytes > OverwriteOptions.MaxChunkSizeBytes
            || options.ChunkSizeBytes % physicalSectorSize != 0
            || options.ChunkSizeBytes % PatternGenerator.BlockSize != 0)
            return Bad(Strings.OptionsChunkSize(physicalSectorSize, OverwriteOptions.MaxChunkSizeBytes));
        return SafetyCheckResult.Ok;
    }

    public MethodAttempt Execute(IRawDisk disk, OverwriteOptions options, IProgress<EraseProgress>? progress, IEraseLog log,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentNullException.ThrowIfNull(log);
        return new Run(this, disk, options, progress, log, cancellationToken).Execute();
    }

    /// <summary>Raised internally to stop the whole operation at once (device gone, access denied, flush failure).</summary>
    private sealed class AbortException(string message, int win32Error, bool deviceGone) : Exception(message)
    {
        public int Win32Error { get; } = win32Error;
        public bool DeviceGone { get; } = deviceGone;
    }

    private sealed class Run(OverwriteEngine engine, IRawDisk disk, OverwriteOptions options, IProgress<EraseProgress>? progress,
        IEraseLog log, CancellationToken ct)
    {
        private const EraseMethod Method = EraseMethod.Overwrite;

        private readonly TimeProvider _time = engine._time;
        private readonly List<UnwrittenRange> _badRanges = [];
        private ProgressTracker _tracker = null!;
        private AlignedBuffer _buffer = null!;
        private AlignedBuffer _sector = null!;
        private int _logical;
        private int _physical;
        private long _length;
        private long _bytesWritten;
        private int _passesCompleted;
        private int _consecutiveFailedChunks;
        private int _verifySubdivisions;
        private bool _stateChanged;
        private VerificationOutcome _verification = VerificationOutcome.NotRequested;
        private TrimOutcome _trim = TrimOutcome.NotRequested;
        private readonly List<string> _warnings = [];

        public MethodAttempt Execute()
        {
            var started = _time.GetUtcNow();
            AttemptOutcome outcome;
            string message = "";
            DeviceStatus? status = null;
            bool blocksFallback = false;
            try
            {
                var validation = Validate(options, SafeLength(), SafeSector(logical: true), SafeSector(logical: false));
                if (!validation.Allowed)
                {
                    log.Error("overwrite.options", validation.Message, Method);
                    return Build(started, AttemptOutcome.NotAttempted, validation.Message, null, false);
                }
                if (ct.IsCancellationRequested)
                    return Build(started, AttemptOutcome.Canceled, Strings.CanceledBeforeStart, null, false);

                _logical = disk.LogicalSectorSize;
                _physical = disk.PhysicalSectorSize;
                long remainder = disk.Length % _logical;
                _length = disk.Length - remainder;

                int alignment = AlignmentFor(_physical);
                using var buffer = new AlignedBuffer(options.ChunkSizeBytes, alignment);
                using var sector = new AlignedBuffer(_physical, alignment);
                _buffer = buffer;
                _sector = sector;

                bool ok = RunPasses(remainder);
                outcome = ok ? AttemptOutcome.Succeeded : AttemptOutcome.Failed;
                if (!ok) message = BuildFailureMessage(remainder);
            }
            catch (OperationCanceledException)
            {
                outcome = AttemptOutcome.Canceled;
                message = _stateChanged ? Strings.OverwriteCanceledPartial : Strings.CanceledBeforeStart;
                log.Warn("overwrite.canceled", message, Method);
            }
            catch (AbortException ex)
            {
                outcome = AttemptOutcome.Failed;
                message = ex.Message;
                status = DeviceStatus.FromWin32(ex.Win32Error);
                blocksFallback = ex.DeviceGone;
                log.Error("overwrite.abort", message, Method, status);
            }
            catch (Exception ex)
            {
                // Never throw for I/O failures: anything unexpected is a failed attempt.
                outcome = AttemptOutcome.Failed;
                message = Strings.UnexpectedError(ex.Message);
                log.Error("overwrite.error", message, Method);
            }

            if (outcome != AttemptOutcome.Succeeded && _trim == TrimOutcome.NotRequested && options is { TrimAfter: true })
                _trim = TrimOutcome.Skipped;
            return Build(started, outcome, message, status, blocksFallback);
        }

        private long SafeLength() => disk.Length;
        private int SafeSector(bool logical) => logical ? disk.LogicalSectorSize : disk.PhysicalSectorSize;

        private static int AlignmentFor(int physical)
        {
            int alignment = 4096;
            while (alignment < physical) alignment <<= 1;
            return alignment;
        }

        private MethodAttempt Build(DateTimeOffset started, AttemptOutcome outcome, string message, DeviceStatus? status, bool blocksFallback) =>
            new()
            {
                Method = Method,
                Outcome = outcome,
                DeviceStateChanged = _stateChanged,
                BlocksFallback = outcome == AttemptOutcome.Failed && blocksFallback,
                FailureMessage = outcome == AttemptOutcome.Succeeded ? "" : message,
                Status = status,
                CriticalWarnings = _warnings.ToArray(),
                StartedAt = started,
                FinishedAt = _time.GetUtcNow(),
                BytesWritten = _bytesWritten,
                PassesCompleted = _passesCompleted,
                UnwrittenRanges = _badRanges.ToArray(),
                Verification = _verification,
                Trim = _trim,
            };

        private string BuildFailureMessage(long remainder)
        {
            if (_badRanges.Count > 0)
            {
                long bytes = _badRanges.Sum(r => r.Length);
                return _verification == VerificationOutcome.Failed
                    ? Strings.OverwriteVerifyFailed(_badRanges.Count, bytes)
                    : Strings.OverwriteUnwritten(_badRanges.Count, bytes);
            }
            return remainder != 0 ? Strings.OverwriteTailRemainder(remainder) : Strings.OverwriteFailedGeneric;
        }

        // ---- passes ------------------------------------------------------------------------------------------

        private bool RunPasses(long remainder)
        {
            int passCount = options.Passes.Count;
            int chunk = options.ChunkSizeBytes;
            long chunkCount = (_length + chunk - 1) / chunk;
            var verifyOffsets = PlanVerification(chunkCount);
            long verifyBytes = verifyOffsets.Sum(o => Math.Min(chunk, _length - o));
            _tracker = new ProgressTracker(_time, progress, (_length * passCount) + verifyBytes);

            PatternGenerator? lastGenerator = null;
            try
            {
                for (int pass = 0; pass < passCount; pass++)
                {
                    bool isLast = pass == passCount - 1;
                    var pattern = options.Passes[pass];
                    var generator = PatternGenerator.Create(pattern);
                    try
                    {
                        var unwritten = WritePass(generator, pass + 1, passCount);
                        if (isLast) _badRanges.AddRange(unwritten);
                    }
                    finally
                    {
                        if (isLast) lastGenerator = generator;
                        else generator.Dispose();
                    }
                }

                if (_badRanges.Count > 0)
                {
                    log.Error("overwrite.unwritten", Strings.OverwriteUnwritten(_badRanges.Count, _badRanges.Sum(r => r.Length)), Method);
                    return false;
                }

                if (options.Verify != VerifyMode.None)
                {
                    _verification = Verify(lastGenerator!, verifyOffsets, verifyBytes);
                    if (_verification != VerificationOutcome.Passed) return false;
                }
            }
            finally
            {
                lastGenerator?.Dispose();
            }

            if (remainder != 0)
            {
                // The tail that is not a whole logical sector cannot be written with sector I/O: never ignore it silently.
                log.Error("overwrite.tail", Strings.OverwriteTailRemainder(remainder), Method);
                return false;
            }

            if (options.Passes[^1] == OverwritePattern.Random && options.ZeroHeadAndTailAfterRandom)
                ZeroHeadAndTail();

            if (options.TrimAfter) _trim = Trim();
            return true;
        }

        private List<UnwrittenRange> WritePass(PatternGenerator generator, int passNumber, int passCount)
        {
            var unwritten = new List<UnwrittenRange>();
            string message = Strings.ProgressOverwriting(passNumber, passCount, Strings.PatternName(generator.Pattern));
            log.Info("overwrite.pass.start", message, Method);
            _tracker.Report(EraseStage.Overwriting, Method, passNumber, passCount, 0, _length, message, force: true);

            int chunk = options.ChunkSizeBytes;
            for (long offset = 0; offset < _length;)
            {
                ct.ThrowIfCancellationRequested();
                int len = (int)Math.Min(chunk, _length - offset);
                var data = _buffer.Span[..len];
                generator.Fill(offset, data);
                WriteChunk(offset, data, unwritten);
                offset += len;
                _tracker.Advance(len);
                _tracker.Report(EraseStage.Overwriting, Method, passNumber, passCount, offset, _length, message);
            }

            try
            {
                disk.Flush();
            }
            catch (Win32IoException ex)
            {
                throw new AbortException(Strings.OverwriteFlushFailed(passNumber, ex.Win32ErrorCode), ex.Win32ErrorCode, ex.IsDeviceGone);
            }

            // A pass that left ranges unwritten is not a completed pass (the report must not count it).
            if (unwritten.Count == 0) _passesCompleted++;
            _tracker.Report(EraseStage.Overwriting, Method, passNumber, passCount, _length, _length, message, force: true);
            if (unwritten.Count > 0)
                log.Error("overwrite.pass.done", Strings.OverwritePassDoneWithErrors(passNumber, unwritten.Count, unwritten.Sum(r => r.Length)), Method);
            else
                log.Info("overwrite.pass.done", Strings.OverwritePassDone(passNumber, passCount), Method);
            return unwritten;
        }

        /// <summary>Writes one chunk: retry the whole chunk, then subdivide down to single logical sectors. Bounded
        /// against an error storm: see <see cref="SubdivisionStormChunks"/> and <see cref="MaxConsecutiveFailedChunks"/>.</summary>
        private void WriteChunk(long offset, ReadOnlySpan<byte> data, List<UnwrittenRange> unwritten)
        {
            long acceptedBefore = _bytesWritten;
            Win32IoException? last = null;
            for (int attempt = 0; attempt <= options.MaxRetriesPerChunk; attempt++)
            {
                last = TryWrite(offset, data);
                if (last is null)
                {
                    _consecutiveFailedChunks = 0;
                    return;
                }
                if (attempt == 0)
                    log.Warn("overwrite.write.error", Strings.OverwriteWriteError(offset, data.Length, last.Win32ErrorCode), Method,
                        DeviceStatus.FromWin32(last.Win32ErrorCode));
            }

            if (_consecutiveFailedChunks >= SubdivisionStormChunks)
                AddRange(unwritten, offset, data.Length, last!.Win32ErrorCode); // storm: no sector-level recovery
            else
                Subdivide(offset, data, unwritten, last!.Win32ErrorCode);

            if (_bytesWritten != acceptedBefore)
            {
                _consecutiveFailedChunks = 0; // part of the chunk was accepted: a localized defect, not a storm
                return;
            }
            if (++_consecutiveFailedChunks == SubdivisionStormChunks)
                log.Error("overwrite.write.storm", Strings.OverwriteStormDegraded(SubdivisionStormChunks), Method,
                    DeviceStatus.FromWin32(last.Win32ErrorCode));
            if (_consecutiveFailedChunks >= MaxConsecutiveFailedChunks)
                throw new AbortException(Strings.OverwriteStormAborted(offset, MaxConsecutiveFailedChunks, last.Win32ErrorCode),
                    last.Win32ErrorCode, deviceGone: false);
        }

        /// <summary>The range failed as a whole: split it and write the parts, recording single sectors that still fail.</summary>
        private void Subdivide(long offset, ReadOnlySpan<byte> data, List<UnwrittenRange> unwritten, int parentError)
        {
            ct.ThrowIfCancellationRequested();
            if (data.Length <= _logical)
            {
                AddRange(unwritten, offset, data.Length, parentError);
                return;
            }

            if (data.Length > _physical)
            {
                // Split on a physical-sector boundary so both halves stay aligned inside the chunk buffer.
                int half = Math.Max(_physical, data.Length / 2 / _physical * _physical);
                WritePart(offset, data[..half], unwritten);
                WritePart(offset + half, data[half..], unwritten);
                return;
            }

            // Inside one physical sector: write logical sectors through an aligned scratch buffer.
            for (int pos = 0; pos < data.Length; pos += _logical)
            {
                ct.ThrowIfCancellationRequested();
                var scratch = _sector.Span[.._logical];
                data.Slice(pos, _logical).CopyTo(scratch);
                var error = TryWrite(offset + pos, scratch);
                if (error is not null) AddRange(unwritten, offset + pos, _logical, error.Win32ErrorCode);
            }
        }

        private void WritePart(long offset, ReadOnlySpan<byte> data, List<UnwrittenRange> unwritten)
        {
            var error = TryWrite(offset, data);
            if (error is not null) Subdivide(offset, data, unwritten, error.Win32ErrorCode);
        }

        /// <summary>One write. Returns null on success, the error for a retryable failure; aborts on fatal errors.</summary>
        private Win32IoException? TryWrite(long offset, ReadOnlySpan<byte> data)
        {
            _stateChanged = true; // even a failed write may have been partially applied
            try
            {
                disk.WriteAt(offset, data);
                _bytesWritten += data.Length;
                return null;
            }
            catch (Win32IoException ex)
            {
                if (IsFatal(ex))
                    throw new AbortException(Strings.OverwriteFatalWrite(offset, ex.Win32ErrorCode), ex.Win32ErrorCode, ex.IsDeviceGone);
                return ex;
            }
        }

        private static bool IsFatal(Win32IoException ex) =>
            ex.IsDeviceGone || ex.Win32ErrorCode is Win32IoException.ErrorAccessDenied or Win32IoException.ErrorWriteProtect;

        private static void AddRange(List<UnwrittenRange> list, long offset, long length, int win32Error)
        {
            if (list.Count > 0)
            {
                var previous = list[^1];
                if (previous.Offset + previous.Length == offset && previous.Win32Error == win32Error)
                {
                    list[^1] = previous with { Length = previous.Length + length };
                    return;
                }
            }
            list.Add(new UnwrittenRange(offset, length, win32Error));
        }

        // ---- verification ------------------------------------------------------------------------------------

        /// <summary>Chunk offsets to read back, ascending. Sample = first chunk, last chunk and N random chunks.</summary>
        private List<long> PlanVerification(long chunkCount)
        {
            int chunk = options.ChunkSizeBytes;
            var offsets = new List<long>();
            if (options.Verify == VerifyMode.None || chunkCount <= 0) return offsets;

            if (options.Verify == VerifyMode.Full || options.SampleCount + 2L >= chunkCount)
            {
                for (long i = 0; i < chunkCount; i++) offsets.Add(i * chunk);
                return offsets;
            }

            var random = engine._sampleRandom ?? Random.Shared;
            var indexes = new SortedSet<long> { 0, chunkCount - 1 };
            int target = options.SampleCount + 2;
            while (indexes.Count < target) indexes.Add(random.NextInt64(chunkCount));
            offsets.AddRange(indexes.Select(i => i * chunk));
            return offsets;
        }

        private VerificationOutcome Verify(PatternGenerator generator, List<long> offsets, long totalBytes)
        {
            int chunk = options.ChunkSizeBytes;
            string message = Strings.ProgressVerifying(Strings.VerifyModeName(options.Verify));
            log.Info("overwrite.verify.start", message, Method);
            using var readBuffer = new AlignedBuffer(chunk, _buffer.Alignment);
            int passCount = options.Passes.Count;
            long done = 0;
            _tracker.Report(EraseStage.Verifying, Method, passCount, passCount, 0, totalBytes, message, force: true);

            foreach (long offset in offsets)
            {
                ct.ThrowIfCancellationRequested();
                int len = (int)Math.Min(chunk, _length - offset);
                VerifyChunk(generator, offset, len, readBuffer);
                done += len;
                _tracker.Advance(len);
                _tracker.Report(EraseStage.Verifying, Method, passCount, passCount, done, totalBytes, message);
            }

            _tracker.Report(EraseStage.Verifying, Method, passCount, passCount, totalBytes, totalBytes, message, force: true);
            if (_badRanges.Count > 0)
            {
                log.Error("overwrite.verify.done", Strings.OverwriteVerifyFailed(_badRanges.Count, _badRanges.Sum(r => r.Length)), Method);
                return VerificationOutcome.Failed;
            }
            log.Info("overwrite.verify.done", Strings.VerifyPassed(offsets.Count, totalBytes), Method);
            return VerificationOutcome.Passed;
        }

        /// <summary>Reads one verification chunk and compares it. A failed read is retried like a failed write and then
        /// narrowed down to the physical sectors that stay unreadable; everything that does read is still compared.
        /// An unreadable sector after an overwrite is always a verification failure, never "passed".</summary>
        private void VerifyChunk(PatternGenerator generator, long offset, int len, AlignedBuffer readBuffer)
        {
            Win32IoException? last = null;
            for (int attempt = 0; attempt <= options.MaxRetriesPerChunk; attempt++)
            {
                last = TryVerifyRead(generator, offset, len, readBuffer);
                if (last is null) return;
            }
            log.Error("overwrite.verify.read-error", Strings.VerifyReadError(offset, len, last!.Win32ErrorCode), Method,
                DeviceStatus.FromWin32(last.Win32ErrorCode));
            if (_verifySubdivisions >= VerifySubdivisionBudget)
            {
                AddRange(_badRanges, offset, len, last.Win32ErrorCode);
                return;
            }
            _verifySubdivisions++;
            VerifySubdivide(generator, offset, len, readBuffer, last.Win32ErrorCode);
        }

        private void VerifySubdivide(PatternGenerator generator, long offset, int len, AlignedBuffer readBuffer, int parentError)
        {
            ct.ThrowIfCancellationRequested();
            if (len <= _physical)
            {
                AddRange(_badRanges, offset, len, parentError);
                return;
            }
            int half = Math.Max(_physical, len / 2 / _physical * _physical);
            foreach (var (partOffset, partLen) in new[] { (offset, half), (offset + half, len - half) })
            {
                var error = TryVerifyRead(generator, partOffset, partLen, readBuffer);
                if (error is not null) VerifySubdivide(generator, partOffset, partLen, readBuffer, error.Win32ErrorCode);
            }
        }

        /// <summary>One read + compare. Returns null when the range was read (mismatches are recorded), the error for
        /// a failed read; aborts when the device is gone.</summary>
        private Win32IoException? TryVerifyRead(PatternGenerator generator, long offset, int len, AlignedBuffer readBuffer)
        {
            var actual = readBuffer.Span[..len];
            try
            {
                disk.ReadAt(offset, actual);
            }
            catch (Win32IoException ex)
            {
                if (ex.IsDeviceGone)
                    throw new AbortException(Strings.VerifyReadFatal(offset, ex.Win32ErrorCode), ex.Win32ErrorCode, true);
                return ex;
            }
            var expected = _buffer.Span[..len];
            generator.Fill(offset, expected);
            if (!actual.SequenceEqual(expected)) RecordMismatches(offset, expected, actual);
            return null;
        }

        private void RecordMismatches(long offset, ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual)
        {
            bool logged = false;
            for (int pos = 0; pos < expected.Length; pos += _logical)
            {
                int len = Math.Min(_logical, expected.Length - pos);
                if (expected.Slice(pos, len).SequenceEqual(actual.Slice(pos, len))) continue;
                AddRange(_badRanges, offset + pos, len, 0);
                if (!logged)
                {
                    log.Error("overwrite.verify.mismatch", Strings.VerifyMismatch(offset + pos), Method);
                    logged = true;
                }
            }
        }

        // ---- head/tail zeroing and TRIM ----------------------------------------------------------------------

        /// <summary>After a verified random pass: zero the first and last MiB so no bogus partition table remains.
        /// A failure here is a warning, not an erase failure (the user data is already verifiably overwritten).</summary>
        private void ZeroHeadAndTail()
        {
            try
            {
                long headEnd = Math.Min(Math.Max(_logical, OverwriteOptions.HeadTailZeroBytes / _logical * _logical), _length);
                long tailStart = Math.Max(headEnd, (_length - OverwriteOptions.HeadTailZeroBytes) / _physical * _physical);
                _buffer.Span.Clear();
                ZeroRange(0, headEnd);
                ZeroRange(tailStart, _length);
                disk.Flush();
                log.Info("overwrite.zero-head-tail", Strings.HeadTailZeroed, Method);
            }
            catch (Win32IoException ex)
            {
                string warning = Strings.HeadTailZeroFailed(ex.Win32ErrorCode);
                _warnings.Add(warning);
                log.Warn("overwrite.zero-head-tail", warning, Method, DeviceStatus.FromWin32(ex.Win32ErrorCode));
            }
        }

        private void ZeroRange(long start, long end)
        {
            for (long offset = start; offset < end;)
            {
                int len = (int)Math.Min(options.ChunkSizeBytes, end - offset);
                disk.WriteAt(offset, _buffer.Span[..len]);
                offset += len;
            }
        }

        private TrimOutcome Trim()
        {
            string message = Strings.ProgressTrimming;
            int passCount = options.Passes.Count;
            long step = Math.Max(_logical, TrimRangeBytes / _logical * _logical);
            _tracker.Report(EraseStage.Trimming, Method, passCount, passCount, 0, _length, message, force: true);
            try
            {
                for (long offset = 0; offset < _length;)
                {
                    if (ct.IsCancellationRequested)
                    {
                        log.Warn("overwrite.trim", Strings.TrimCanceled, Method);
                        return TrimOutcome.Skipped;
                    }
                    long len = Math.Min(step, _length - offset);
                    disk.TrimRange(offset, len);
                    offset += len;
                    _tracker.Report(EraseStage.Trimming, Method, passCount, passCount, offset, _length, message);
                }
            }
            catch (Win32IoException ex)
            {
                bool unsupported = ex.Win32ErrorCode is Win32IoException.ErrorInvalidFunction or Win32IoException.ErrorNotSupported;
                log.Warn("overwrite.trim", unsupported ? Strings.TrimNotSupported : Strings.TrimFailed(ex.Win32ErrorCode), Method,
                    DeviceStatus.FromWin32(ex.Win32ErrorCode));
                return unsupported ? TrimOutcome.NotSupported : TrimOutcome.Failed;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log.Warn("overwrite.trim", Strings.UnexpectedError(ex.Message), Method);
                return TrimOutcome.Failed;
            }
            log.Info("overwrite.trim", Strings.TrimDone, Method);
            return TrimOutcome.Succeeded;
        }
    }
}
