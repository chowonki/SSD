using System.Buffers.Binary;
using System.Text;
using SecureErase.Core;

namespace SecureErase.Tests;

/// <summary>Clock that only moves when told to.</summary>
internal sealed class ManualTimeProvider : TimeProvider
{
    private long _ticks;
    private static readonly DateTimeOffset Epoch = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    public override long GetTimestamp() => Interlocked.Read(ref _ticks);
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override DateTimeOffset GetUtcNow() => Epoch.AddTicks(GetTimestamp());
    public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
}

/// <summary>Synchronous progress sink (System.Progress posts asynchronously, which makes ordering tests flaky).</summary>
internal sealed class ProgressList : IProgress<EraseProgress>
{
    public List<EraseProgress> Items { get; } = [];
    public Action<EraseProgress>? OnReport { get; set; }
    public void Report(EraseProgress value)
    {
        lock (Items) Items.Add(value);
        OnReport?.Invoke(value);
    }
}

/// <summary>In-memory raw disk enforcing the unbuffered I/O alignment contract, with fault injection.</summary>
internal sealed class FakeRawDisk : IRawDisk
{
    private readonly byte[]? _data;

    public FakeRawDisk(long length, int logical = 512, int physical = 512, bool sparse = false)
    {
        Length = length;
        LogicalSectorSize = logical;
        PhysicalSectorSize = physical;
        _data = sparse ? null : new byte[length];
    }

    public long Length { get; }
    public int LogicalSectorSize { get; }
    public int PhysicalSectorSize { get; }
    public bool Writable { get; set; } = true;

    /// <summary>The backing bytes (null in sparse mode).</summary>
    public byte[] Data => _data ?? throw new InvalidOperationException("sparse");

    /// <summary>Returns a Win32 error code to fail the write of (offset, length), or null to let it succeed.</summary>
    public Func<long, int, int?>? WriteFault { get; set; }
    public Func<long, int, int?>? ReadFault { get; set; }
    /// <summary>Return true to silently DROP the write (a lying disk).</summary>
    public Func<long, int, bool>? DropWrite { get; set; }
    public int? FlushError { get; set; }
    public int? TrimError { get; set; }
    public Action<long, int>? OnWrite { get; set; }
    public Action<long, long>? OnTrim { get; set; }

    public int WriteCalls { get; private set; }
    public int FlushCalls { get; private set; }
    public List<(long Offset, int Length)> Reads { get; } = [];
    public List<(long Offset, long Length)> Trims { get; } = [];
    public long BytesAccepted { get; private set; }

    public void Fill(byte value) => Array.Fill(Data, value);

    public void FillRandom(int seed = 1) => new Random(seed).NextBytes(Data);

    private void Check(long offset, int length, ReadOnlySpan<byte> buffer)
    {
        if (offset < 0 || offset % LogicalSectorSize != 0) throw new ArgumentException($"offset {offset} not sector aligned");
        if (length % LogicalSectorSize != 0) throw new ArgumentException($"length {length} not sector aligned");
        if (offset + length > Length) throw new ArgumentException("beyond end of disk");
        if (!AlignedBuffer.IsAligned(buffer, PhysicalSectorSize)) throw new ArgumentException("buffer memory not aligned");
    }

    public void ReadAt(long offset, Span<byte> buffer)
    {
        Check(offset, buffer.Length, buffer);
        Reads.Add((offset, buffer.Length));
        if (ReadFault?.Invoke(offset, buffer.Length) is { } error)
            throw new Win32IoException("ReadFile", error, offset: offset);
        if (_data is null) buffer.Clear();
        else _data.AsSpan((int)offset, buffer.Length).CopyTo(buffer);
    }

    public void WriteAt(long offset, ReadOnlySpan<byte> buffer)
    {
        if (!Writable) throw new InvalidOperationException("not exclusive");
        Check(offset, buffer.Length, buffer);
        WriteCalls++;
        OnWrite?.Invoke(offset, buffer.Length);
        if (WriteFault?.Invoke(offset, buffer.Length) is { } error)
            throw new Win32IoException("WriteFile", error, offset: offset);
        BytesAccepted += buffer.Length;
        if (DropWrite?.Invoke(offset, buffer.Length) == true) return;
        if (_data is not null) buffer.CopyTo(_data.AsSpan((int)offset));
    }

    public void Flush()
    {
        FlushCalls++;
        if (FlushError is { } error) throw new Win32IoException("FlushFileBuffers", error);
    }

    public void TrimRange(long offset, long length)
    {
        if (!Writable) throw new InvalidOperationException("not exclusive");
        if (offset % LogicalSectorSize != 0 || length % LogicalSectorSize != 0 || length <= 0 || offset + length > Length)
            throw new ArgumentException("bad trim range");
        OnTrim?.Invoke(offset, length);
        if (TrimError is { } error) throw new Win32IoException("IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES", error);
        Trims.Add((offset, length));
    }

    public void Dispose() { }
}

internal sealed class FakeAta(Func<AtaCommand, AtaCommandResult> handler) : IAtaPassThrough
{
    public List<AtaCommand> Commands { get; } = [];
    public AtaCommandResult Execute(AtaCommand command)
    {
        Commands.Add(command);
        return handler(command);
    }
    public static FakeAta Unsupported(int win32 = 1) => new(_ => new AtaCommandResult { Win32Error = win32 });
}

internal sealed class FakeScsi(Func<ScsiCommand, ScsiCommandResult> handler) : IScsiPassThrough
{
    public List<ScsiCommand> Commands { get; } = [];
    public ScsiCommandResult Execute(ScsiCommand command)
    {
        Commands.Add(command);
        return handler(command);
    }
    public static FakeScsi Unsupported(int win32 = 1) => new(_ => new ScsiCommandResult { Win32Error = win32 });
}

/// <summary>Scriptable NVMe device.</summary>
internal sealed class FakeNvme : INvmeDevice
{
    public byte[] Controller { get; set; } = NvmeData.Controller();
    public byte[] Namespace { get; set; } = NvmeData.Namespace();
    public int ControllerError { get; set; }
    public int NamespaceError { get; set; }
    /// <summary>Produces the sanitize log for each read; null result = Win32 error 1.</summary>
    public Func<byte[]?> SanitizeLog { get; set; } = () => NvmeData.SanitizeLog(0);
    public Func<NvmeAdminCommand, NvmeCommandResult> OnAdmin { get; set; } = _ => new NvmeCommandResult { Win32Error = 0, ReturnStatus = 1 };
    public List<NvmeAdminCommand> AdminCommands { get; } = [];
    public int LogReads { get; private set; }

    public NvmeDataResult IdentifyController() =>
        ControllerError != 0 ? new NvmeDataResult { Win32Error = ControllerError } : new NvmeDataResult { Win32Error = 0, Data = Controller };

    public NvmeDataResult IdentifyNamespace(uint namespaceId = 0) =>
        NamespaceError != 0 ? new NvmeDataResult { Win32Error = NamespaceError } : new NvmeDataResult { Win32Error = 0, Data = Namespace };

    public NvmeDataResult GetLogPage(byte logId, int length, NvmeQueryScope scope)
    {
        Assert.Equal(0x81, logId);
        Assert.Equal(512, length);
        LogReads++;
        var data = SanitizeLog();
        return data is null ? new NvmeDataResult { Win32Error = 1 } : new NvmeDataResult { Win32Error = 0, Data = data };
    }

    public NvmeCommandResult SendAdminCommand(NvmeAdminCommand command)
    {
        AdminCommands.Add(command);
        return OnAdmin(command);
    }
}

internal static class NvmeData
{
    public static byte[] Controller(ushort oacs = 0x0002, uint sanicap = 0x3, byte fna = 0x04, uint nn = 1, ushort vid = 0x144D)
    {
        var d = new byte[4096];
        BinaryPrimitives.WriteUInt16LittleEndian(d, vid);
        Encoding.ASCII.GetBytes("S5GXNX0T123456A     ", d.AsSpan(4, 20));
        Encoding.ASCII.GetBytes("Samsung SSD 980 PRO 1TB".PadRight(40), d.AsSpan(24, 40));
        Encoding.ASCII.GetBytes("5B2QGXA7", d.AsSpan(64, 8));
        BinaryPrimitives.WriteUInt16LittleEndian(d.AsSpan(256), oacs);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(328), sanicap);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(516), nn);
        d[524] = fna;
        return d;
    }

    public static byte[] Namespace(byte flbas = 0, byte dps = 0, ulong nsze = 1000, byte lbads = 9, ulong nvmcap = 0)
    {
        var d = new byte[4096];
        BinaryPrimitives.WriteUInt64LittleEndian(d, nsze);
        BinaryPrimitives.WriteUInt64LittleEndian(d.AsSpan(8), nsze);
        d[26] = flbas;
        d[29] = dps;
        BinaryPrimitives.WriteUInt64LittleEndian(d.AsSpan(48), nvmcap);
        for (int i = 0; i < 16; i++) d[128 + (i * 4) + 2] = lbads;
        return d;
    }

    public static byte[] SanitizeLog(ushort sstat, uint scdw10 = 0, ushort sprog = 0xFFFF, uint cryptoSeconds = 0xFFFFFFFF, uint blockSeconds = 0xFFFFFFFF)
    {
        var d = new byte[512];
        BinaryPrimitives.WriteUInt16LittleEndian(d, sprog);
        BinaryPrimitives.WriteUInt16LittleEndian(d.AsSpan(2), sstat);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(4), scdw10);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(8), 0xFFFFFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(12), blockSeconds);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(16), cryptoSeconds);
        return d;
    }
}

/// <summary>Builds IDENTIFY DEVICE blocks word by word.</summary>
internal sealed class AtaIdentifyBuilder
{
    public ushort[] Words { get; } = new ushort[256];

    public AtaIdentifyBuilder()
    {
        String(10, 10, "WD-WCC4E1234567");
        String(23, 4, "80.00A80");
        String(27, 20, "WDC WD40EFRX-68N32N0");
        Words[83] = 0x4400; // valid + 48-bit
        Words[87] = 0x4000;
        Words[100] = 0x5000;
    }

    public AtaIdentifyBuilder Word(int index, ushort value)
    {
        Words[index] = value;
        return this;
    }

    public AtaIdentifyBuilder String(int firstWord, int wordCount, string text)
    {
        var padded = text.PadRight(wordCount * 2);
        for (int i = 0; i < wordCount; i++)
            Words[firstWord + i] = (ushort)((padded[i * 2] << 8) | padded[(i * 2) + 1]); // first char in the HIGH byte
        return this;
    }

    public byte[] Build()
    {
        var data = new byte[512];
        for (int i = 0; i < 256; i++) BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(i * 2), Words[i]);
        return data;
    }
}

/// <summary>Behavioural model of an ATA drive (Security + Sanitize feature sets) behind an ATA pass-through.</summary>
internal sealed class SimulatedAtaDrive : IAtaPassThrough
{
    public AtaIdentifyBuilder Identify { get; } = new();
    public bool SecuritySupported { get; set; } = true;
    public bool EnhancedSupported { get; set; } = true;
    public bool Enabled { get; set; }
    public bool Locked { get; set; }
    public bool Frozen { get; set; }
    public bool CountExpired { get; set; }
    public bool EraseUnitFails { get; set; }
    public bool DisableFails { get; set; }
    public bool UnlockFails { get; set; }
    public int UnlockAttempts { get; private set; }
    public bool Prepared { get; private set; }
    public byte[]? Password { get; private set; }
    public bool? LastEraseEnhanced { get; private set; }
    public int Erased { get; private set; }
    public Action? OnErase { get; set; }

    public bool SanitizeFrozen { get; set; }
    public bool SanitizeFailureState { get; set; }
    public bool SanitizeWillSucceed { get; set; } = true;
    public int SanitizePollsInProgress { get; set; } = 2;
    public bool SanitizeCompletedBit { get; set; }
    private int _remainingPolls = -1;

    /// <summary>Checked first; return non-null to override the simulation for a command.</summary>
    public Func<AtaCommand, AtaCommandResult?>? Override { get; set; }
    public List<AtaCommand> Commands { get; } = [];
    public IEnumerable<byte> Opcodes => Commands.Select(c => c.Command);

    public static AtaCommandResult Ok(ushort count = 0, ulong lba = 0, bool high = false, byte[]? data = null) =>
        new() { Win32Error = 0, RegistersValid = true, Status = 0x50, Count = count, Lba = lba, HighOrderValid = high, DataIn = data ?? [] };

    public static AtaCommandResult Abort(ulong lba = 0) =>
        new() { Win32Error = 0, RegistersValid = true, Status = 0x51, Error = 0x04, Lba = lba };

    public byte[] IdentifyData()
    {
        ushort w128 = 0;
        if (SecuritySupported) w128 |= 1;
        if (Enabled) w128 |= 2;
        if (Locked) w128 |= 4;
        if (Frozen) w128 |= 8;
        if (CountExpired) w128 |= 16;
        if (EnhancedSupported) w128 |= 32;
        Identify.Words[128] = w128;
        Identify.Words[82] = (ushort)(SecuritySupported ? 2 : 0);
        Identify.Words[85] = (ushort)(Enabled ? 2 : 0);
        return Identify.Build();
    }

    public AtaCommandResult Execute(AtaCommand c)
    {
        Commands.Add(c);
        if (Override?.Invoke(c) is { } forced) return forced;
        switch (c.Command)
        {
            case 0xEC:
                return Ok(data: IdentifyData());
            case 0xF1:
                if (!SecuritySupported || Frozen || Locked) return Abort();
                Password = c.DataOut!.AsSpan(2, 32).ToArray();
                Enabled = true;
                return Ok();
            case 0xF3:
                if (Frozen) return Abort();
                Prepared = true;
                return Ok();
            case 0xF4:
            {
                bool enhanced = (c.DataOut![0] & 0x02) != 0;
                bool wasPrepared = Prepared;
                Prepared = false;
                if (!wasPrepared || !Enabled || Frozen || EraseUnitFails || (enhanced && !EnhancedSupported)
                    || !c.DataOut.AsSpan(2, 32).SequenceEqual(Password))
                    return Abort();
                LastEraseEnhanced = enhanced;
                Enabled = false;
                Erased++;
                OnErase?.Invoke();
                return Ok();
            }
            case 0xF2:
                UnlockAttempts++;
                if (!Enabled || !Locked || Frozen || UnlockFails || !c.DataOut!.AsSpan(2, 32).SequenceEqual(Password)) return Abort();
                Locked = false;
                return Ok();
            case 0xF6:
                if (Locked) return Abort(); // ACS: DISABLE PASSWORD is aborted while the device is locked
                if (Frozen || DisableFails || !c.DataOut!.AsSpan(2, 32).SequenceEqual(Password)) return Abort();
                Enabled = false;
                return Ok();
            case 0xB4:
                return Sanitize(c);
            default:
                return Abort();
        }
    }

    private AtaCommandResult Sanitize(AtaCommand c)
    {
        if (!c.Is48Bit) return Abort(2);
        if (c.Features == 0x0000)
        {
            if (_remainingPolls > 0)
            {
                _remainingPolls--;
                return Ok(count: 0x4000, lba: 0x8000, high: true);
            }
            if (_remainingPolls == 0)
            {
                _remainingPolls = -1;
                SanitizeCompletedBit = SanitizeWillSucceed;
                SanitizeFailureState = !SanitizeWillSucceed;
                if (SanitizeWillSucceed)
                {
                    Erased++;
                    OnErase?.Invoke();
                }
            }
            if (SanitizeFailureState) return Abort(1);
            ushort count = 0;
            if (SanitizeCompletedBit) count |= 0x8000;
            if (SanitizeFrozen) count |= 0x2000;
            return Ok(count: count, lba: 0xFFFF, high: true);
        }
        ulong signature = c.Features switch { 0x0011 => 0x43727970UL, 0x0012 => 0x426B4572UL, _ => 0 };
        if (signature == 0 || c.Lba != signature) return Abort(2);
        if (SanitizeFrozen) return Abort(3);
        SanitizeCompletedBit = false;
        SanitizeFailureState = false;
        _remainingPolls = SanitizePollsInProgress;
        return Ok(count: 0x4000, lba: 0, high: true);
    }
}

internal sealed class FakeSession : IDiskSession
{
    public required DiskInfo Disk { get; init; }
    public bool IsExclusive { get; init; } = true;
    public required IRawDisk RawDisk { get; init; }
    public INvmeDevice? Nvme { get; init; }
    public IAtaPassThrough Ata { get; init; } = FakeAta.Unsupported();
    public IScsiPassThrough Scsi { get; init; } = FakeScsi.Unsupported();
    public Func<ReinitializeMediaOptions?, Win32Result> OnReinitialize { get; init; } = _ => new Win32Result(1);
    public List<ReinitializeMediaOptions?> ReinitializeCalls { get; } = [];
    public int DeleteLayoutCalls { get; private set; }
    public int UpdatePropertiesCalls { get; private set; }
    public bool Disposed { get; private set; }

    public Win32Result ReinitializeMedia(ReinitializeMediaOptions? options)
    {
        if (!IsExclusive) throw new InvalidOperationException();
        ReinitializeCalls.Add(options);
        return OnReinitialize(options);
    }

    public Win32Result DeleteDriveLayout()
    {
        if (!IsExclusive) throw new InvalidOperationException();
        DeleteLayoutCalls++;
        return Win32Result.Success;
    }

    public Win32Result UpdateProperties()
    {
        UpdatePropertiesCalls++;
        return Win32Result.Success;
    }

    public void Dispose() => Disposed = true;
}

internal sealed class FakeEnvironment : IPlatformEnvironment
{
    public bool IsWindowsPE { get; set; }
    public bool IsElevated { get; set; } = true;
    public Version OSVersion { get; set; } = new(10, 0, 22631);
}

internal sealed class FakeEnumerator : IDiskEnumerator
{
    public List<DiskInfo> Disks { get; } = [];
    public int GetDiskCalls { get; private set; }
    /// <summary>Invoked before each GetDisk with the 1-based call number (lets a test swap the disk mid-operation).</summary>
    public Action<int>? BeforeGetDisk { get; set; }
    public IReadOnlyList<DiskInfo> GetDisks() => Disks.OrderBy(d => d.Index).ToArray();
    public DiskInfo? GetDisk(int index)
    {
        GetDiskCalls++;
        BeforeGetDisk?.Invoke(GetDiskCalls);
        return Disks.FirstOrDefault(d => d.Index == index);
    }
}

internal sealed class FakeSessionFactory : IDiskSessionFactory
{
    public required Func<DiskInfo, bool, FakeSession> Create { get; init; }
    public Exception? ExclusiveError { get; set; }
    public Exception? QueryError { get; set; }
    public List<FakeSession> QuerySessions { get; } = [];
    public List<FakeSession> ExclusiveSessions { get; } = [];
    public List<DiskSessionOptions> ExclusiveOptions { get; } = [];

    public IDiskSession OpenForQuery(DiskInfo disk)
    {
        if (QueryError is not null) throw QueryError;
        var s = Create(disk, false);
        QuerySessions.Add(s);
        return s;
    }

    public IDiskSession OpenExclusive(DiskInfo disk, DiskSessionOptions options, IEraseLog log)
    {
        ExclusiveOptions.Add(options);
        if (ExclusiveError is not null) throw ExclusiveError;
        log.Info("volume.lock", "locked");
        log.Info("volume.dismount", "dismounted");
        log.Info("disk.open", "opened");
        var s = Create(disk, true);
        ExclusiveSessions.Add(s);
        return s;
    }
}

/// <summary>Scriptable firmware eraser for orchestration tests.</summary>
internal sealed class FakeEraser(EraseMethodFamily family) : IFirmwareEraser
{
    public EraseMethodFamily Family => family;
    public List<MethodCapability> Capabilities { get; } = [];
    public Func<IDiskSession, EraseMethod, MethodAttempt>? OnExecute { get; set; }
    public Exception? ProbeThrows { get; set; }
    public List<EraseMethod> Executed { get; } = [];
    public int ProbeCalls { get; private set; }
    public TimeSpan? LastTimeout { get; private set; }

    public FakeEraser With(EraseMethod method, MethodAvailability availability, CapabilityBlockReason reason = CapabilityBlockReason.None)
    {
        Capabilities.Add(new MethodCapability
        {
            Method = method, Availability = availability, BlockReason = reason,
            BlockReasonText = reason == CapabilityBlockReason.None ? "" : Strings.BlockReasonText(reason),
            SanitizationLevel = method.GetSanitizationLevel(),
        });
        return this;
    }

    public IReadOnlyList<MethodCapability> Probe(IDiskSession session, IPlatformEnvironment environment, IEraseLog log)
    {
        ProbeCalls++;
        if (ProbeThrows is not null) throw ProbeThrows;
        return Capabilities;
    }

    public Task<MethodAttempt> ExecuteAsync(IDiskSession session, EraseMethod method, TimeSpan? timeout,
        IProgress<EraseProgress>? progress, IEraseLog log, CancellationToken cancellationToken)
    {
        Executed.Add(method);
        LastTimeout = timeout;
        progress?.Report(new EraseProgress { Stage = EraseStage.FirmwareErasing, Method = method });
        return Task.FromResult(OnExecute!(session, method));
    }

    public static MethodAttempt Attempt(EraseMethod method, AttemptOutcome outcome, bool changed = false, bool blocks = false,
        string message = "", params string[] warnings) => new()
        {
            Method = method, Outcome = outcome, DeviceStateChanged = changed, BlocksFallback = blocks,
            FailureMessage = message, CriticalWarnings = warnings,
        };
}

internal static class TestDisks
{
    public static DiskInfo Disk(long size, BusType bus = BusType.Sata, int index = 1, int logical = 512, int physical = 512,
        string serial = "SN-ABC12345", bool? ssd = false) => new()
        {
            Index = index,
            DevicePath = $@"\\.\PhysicalDrive{index}",
            SizeBytes = size,
            SerialNumber = serial,
            Model = "Test Disk",
            BusType = bus,
            LogicalSectorSize = logical,
            PhysicalSectorSize = physical,
            IsSsd = ssd,
        };

    public static string Token(DiskInfo disk) => ConfirmationPhrase.For(disk);
}
