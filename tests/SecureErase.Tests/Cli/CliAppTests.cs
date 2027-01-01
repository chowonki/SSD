using System.Text;
using System.Text.Json;
using SecureErase.Cli;
using SecureErase.Core;

namespace SecureErase.Tests.Cli;

/// <summary>Scripted console: captures output, feeds input lines, lets a test press Ctrl+C.</summary>
internal sealed class TestConsole : IConsole
{
    private readonly Queue<string> _input = new();
    private readonly object _gate = new();
    public StringBuilder OutText { get; } = new();
    public StringBuilder ErrorText { get; } = new();
    public List<(string Text, ConsoleTone Tone)> Writes { get; } = [];
    public Action? CancelHandler { get; private set; }
    public bool IsInputInteractive { get; set; } = true;
    public bool IsOutputInteractive { get; set; }
    public int Width { get; set; } = 100;
    public int ReadCalls { get; private set; }

    public TestConsole(params string[] input)
    {
        foreach (string line in input) _input.Enqueue(line);
    }

    public string Out { get { lock (_gate) return OutText.ToString(); } }
    public string Error { get { lock (_gate) return ErrorText.ToString(); } }

    public void Write(string text, ConsoleTone tone = ConsoleTone.Normal)
    {
        lock (_gate)
        {
            OutText.Append(text);
            Writes.Add((text, tone));
        }
    }

    public void WriteLine(string text = "", ConsoleTone tone = ConsoleTone.Normal) => Write(text + "\n", tone);

    public void WriteErrorLine(string text)
    {
        lock (_gate) ErrorText.Append(text).Append('\n');
    }

    /// <summary>Invoked before each ReadLine with the 1-based call number.</summary>
    public Action<int>? OnRead { get; set; }

    public string? ReadLine()
    {
        ReadCalls++;
        OnRead?.Invoke(ReadCalls);
        return _input.Count > 0 ? _input.Dequeue() : null;
    }

    public IDisposable CaptureCancelKey(Action handler)
    {
        CancelHandler = handler;
        return new Release(() => CancelHandler = null);
    }

    private sealed class Release(Action action) : IDisposable
    {
        public void Dispose() => action();
    }
}

public class CliAppTests
{
    private const long Size = 8L * 1024 * 1024;

    /// <summary>Real service (real safety policy, planner, overwrite engine) over fake hardware.</summary>
    private sealed class World
    {
        public FakeEnumerator Enumerator { get; } = new();
        public FakeEnvironment Environment { get; } = new();
        public FakeRawDisk Raw { get; } = new(Size);
        public FakeSessionFactory Sessions { get; }
        public DiskInfo Disk { get; }
        public int ServiceCreations { get; private set; }

        public World(Func<DiskInfo, DiskInfo>? customize = null)
        {
            var disk = TestDisks.Disk(Size, BusType.Usb) with
            {
                Volumes =
                [
                    new VolumeInfo { VolumeGuidPath = @"\\?\Volume{11111111-2222-3333-4444-555555555555}\", MountPoints = [@"E:\"], Label = "사진", FileSystem = "NTFS", SizeBytes = Size, DiskIndexes = [1] },
                ],
            };
            Disk = customize?.Invoke(disk) ?? disk;
            Raw.FillRandom(7);
            Enumerator.Disks.Add(Disk);
            Sessions = new FakeSessionFactory
            {
                Create = (d, exclusive) => new FakeSession { Disk = d, RawDisk = Raw, IsExclusive = exclusive },
            };
        }

        public string Phrase => ConfirmationPhrase.For(Disk);
        public bool Untouched => Raw.WriteCalls == 0 && Raw.Trims.Count == 0 && Sessions.ExclusiveSessions.Count == 0;
        public bool IsZero => Raw.Data.AsSpan().IndexOfAnyExcept((byte)0) < 0;

        public ISecureEraseService Service()
        {
            ServiceCreations++;
            return SecureEraseServiceFactory.Create(new PlatformServices(Enumerator, Sessions, Environment));
        }

        public int Run(TestConsole console, params string[] args) =>
            new CliApp(Service, console).RunAsync(args).GetAwaiter().GetResult();
    }

    // ---- usage / platform ---------------------------------------------------------------------------------------

    [Fact]
    public void UsageError_Returns2_AndNeverCreatesTheService()
    {
        var w = new World();
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Usage, w.Run(console, "erase", "1"));
        Assert.Equal(0, w.ServiceCreations);
        Assert.Contains("--method", console.Error);
        Assert.Contains("--help", console.Error);
    }

    [Fact]
    public void Help_ListsEveryMethodIdAndExitCodes_WithoutService()
    {
        var w = new World();
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Success, w.Run(console, "--help"));
        Assert.Equal(0, w.ServiceCreations);
        foreach (var method in Enum.GetValues<EraseMethod>()) Assert.Contains(method.GetId(), console.Out);
        foreach (string option in new[] { "--passes", "--verify", "--no-trim", "--allow-fallback-overwrite", "--dry-run", "--yes", "--confirm", "--report", "--json" })
            Assert.Contains(option, console.Out);
    }

    [Fact]
    public void UnsupportedPlatform_Returns5()
    {
        var console = new TestConsole();
        var app = new CliApp(() => throw new PlatformNotSupportedException(Strings.WindowsOnly), console);
        Assert.Equal(ExitCodes.NotSupported, app.RunAsync(["list"]).GetAwaiter().GetResult());
        Assert.Contains(Strings.WindowsOnly, console.Error);

        app = new CliApp(() => throw new NotImplementedException("not wired"), console);
        Assert.Equal(ExitCodes.NotSupported, app.RunAsync(["list"]).GetAwaiter().GetResult());
    }

    [Fact]
    public void RealFactoryOnThisPlatform_Returns5()
    {
        if (OperatingSystem.IsWindows()) return;
        var console = new TestConsole();
        var app = new CliApp(SecureEraseServiceFactory.CreateForCurrentPlatform, console);
        Assert.Equal(ExitCodes.NotSupported, app.RunAsync(["info", "0"]).GetAwaiter().GetResult());
    }

    [Theory]
    [InlineData("list")]
    [InlineData("info 1")]
    [InlineData("erase 1 --method overwrite --dry-run")]
    public void NotElevated_Returns5_AndTouchesNothing(string commandLine)
    {
        var w = new World();
        w.Environment.IsElevated = false;
        var console = new TestConsole();
        Assert.Equal(ExitCodes.NotSupported, w.Run(console, commandLine.Split(' ')));
        Assert.Contains(Strings.NotElevated, console.Error);
        Assert.True(w.Untouched);
        Assert.Empty(w.Sessions.QuerySessions);
    }

    [Fact]
    public void Win32Failure_Returns1_WithTheCode()
    {
        var console = new TestConsole();
        var app = new CliApp(() => throw new Win32IoException("CreateFile", 5), console);
        Assert.Equal(ExitCodes.Failed, app.RunAsync(["list"]).GetAwaiter().GetResult());
        Assert.Contains("5", console.Error);
    }

    // ---- list / info --------------------------------------------------------------------------------------------

    [Fact]
    public void List_ShowsTableWithProtectedReason()
    {
        var w = new World();
        var system = TestDisks.Disk(Size * 4, BusType.Nvme, index: 0, serial: "SYS-0001", ssd: true) with { IsSystemDisk = true, IsBootDisk = true };
        w.Enumerator.Disks.Add(system);
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Success, w.Run(console, "list"));
        Assert.Contains("SN-ABC12345", console.Out);
        Assert.Contains("SYS-0001", console.Out);
        Assert.Contains("E:", console.Out);
        Assert.Contains("SSD", console.Out);
        Assert.Contains("HDD", console.Out);
        Assert.Contains(system.ProtectedReason, console.Out);
        Assert.Equal("", console.Error);
    }

    [Fact]
    public void List_Json_IsValidJsonWithAllDisks()
    {
        var w = new World();
        w.Enumerator.Disks.Add(TestDisks.Disk(Size, BusType.Nvme, index: 0, serial: "SYS-0001", ssd: null) with { IsBootDisk = true });
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Success, w.Run(console, "list", "--json"));
        using var doc = JsonDocument.Parse(console.Out);
        var array = doc.RootElement;
        Assert.Equal(2, array.GetArrayLength());
        Assert.Equal(0, array[0].GetProperty("index").GetInt32());
        Assert.True(array[0].GetProperty("isProtected").GetBoolean());
        Assert.Equal("BootDisk", array[0].GetProperty("protection")[0].GetString());
        Assert.Equal(JsonValueKind.Null, array[0].GetProperty("mediaType").ValueKind);
        Assert.Equal("SN-ABC12345", array[1].GetProperty("serialNumber").GetString());
        Assert.Equal(Size, array[1].GetProperty("sizeBytes").GetInt64());
        Assert.Equal("E:", array[1].GetProperty("driveLetters")[0].GetString());
        Assert.Equal("사진", array[1].GetProperty("volumes")[0].GetProperty("label").GetString());
        Assert.Contains("사진", console.Out); // Korean is not \u-escaped
    }

    [Fact]
    public void Info_ShowsDetailsCapabilitiesAndPhrase_WithoutExclusiveAccess()
    {
        var w = new World();
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Success, w.Run(console, "info", "1"));
        foreach (var method in EraseMethods.AllConcrete) Assert.Contains(method.GetId(), console.Out);
        Assert.Contains(w.Phrase, console.Out);
        Assert.Contains("사진", console.Out);
        Assert.Contains(Strings.AvailabilityName(MethodAvailability.Available), console.Out);
        Assert.True(w.Untouched);
    }

    [Fact]
    public void Info_ProtectedDisk_ShowsReason_NoPhrase_NoProbe()
    {
        var w = new World(d => d with { IsBootDisk = true });
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Success, w.Run(console, "info", "1"));
        Assert.Contains(w.Disk.ProtectedReason, console.Out);
        Assert.DoesNotContain(w.Phrase, console.Out);
        Assert.Empty(w.Sessions.QuerySessions);
    }

    [Fact]
    public void Info_UnknownDisk_Returns2()
    {
        var w = new World();
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Usage, w.Run(console, "info", "9"));
        Assert.Contains("9", console.Error);
    }

    // ---- erase: refusals ----------------------------------------------------------------------------------------

    public static TheoryData<string> ProtectionCases => new()
    {
        nameof(DiskInfo.IsSystemDisk), nameof(DiskInfo.IsBootDisk), nameof(DiskInfo.HasPageFile),
        nameof(DiskInfo.HostsRunningExecutable), nameof(DiskInfo.IsStoragePoolMember), nameof(DiskInfo.IsClustered), "StorageSpaces",
    };

    [Theory]
    [MemberData(nameof(ProtectionCases))]
    public void Erase_ProtectedDisk_Returns3_EvenWithYesAndCorrectPhrase(string flag)
    {
        var w = new World(d => flag switch
        {
            nameof(DiskInfo.IsSystemDisk) => d with { IsSystemDisk = true },
            nameof(DiskInfo.IsBootDisk) => d with { IsBootDisk = true },
            nameof(DiskInfo.HasPageFile) => d with { HasPageFile = true },
            nameof(DiskInfo.HostsRunningExecutable) => d with { HostsRunningExecutable = true },
            nameof(DiskInfo.IsStoragePoolMember) => d with { IsStoragePoolMember = true },
            nameof(DiskInfo.IsClustered) => d with { IsClustered = true },
            _ => d with { BusType = BusType.StorageSpaces },
        });
        Assert.True(w.Disk.IsProtected);
        var console = new TestConsole();
        int code = w.Run(console, "erase", "1", "--method", "overwrite", "--yes", "--confirm", w.Phrase, "--force-dismount");
        Assert.Equal(ExitCodes.Refused, code);
        Assert.Contains(w.Disk.ProtectedReason, console.Error);
        Assert.True(w.Untouched);
        Assert.Empty(w.Sessions.QuerySessions);
    }

    [Fact]
    public void Erase_ReadOnlyDisk_Returns3()
    {
        var w = new World(d => d with { IsReadOnly = true });
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Refused, w.Run(console, "erase", "1", "--method", "overwrite", "--yes", "--confirm", w.Phrase));
        Assert.Contains(Strings.ReadOnlyDisk, console.Error);
        Assert.True(w.Untouched);
    }

    [Theory]
    [InlineData("ERASE-WRONG")]
    [InlineData("erase-abc12345")] // case matters
    [InlineData("yes")]
    public void Erase_NonInteractive_WrongPhrase_Returns3_Untouched(string phrase)
    {
        var w = new World();
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Refused, w.Run(console, "erase", "1", "--method", "overwrite", "--yes", "--confirm", phrase));
        Assert.True(w.Untouched);
        Assert.Equal(0, console.ReadCalls);
    }

    [Fact]
    public void Erase_RedirectedInput_WithoutYes_Returns2_Untouched()
    {
        var w = new World();
        var console = new TestConsole(w.Phrase) { IsInputInteractive = false };
        Assert.Equal(ExitCodes.Usage, w.Run(console, "erase", "1", "--method", "overwrite"));
        Assert.True(w.Untouched);
        Assert.Equal(0, console.ReadCalls);
        Assert.Contains("--yes", console.Error);
    }

    [Fact]
    public void Erase_UnknownDisk_Returns2()
    {
        var w = new World();
        Assert.Equal(ExitCodes.Usage, w.Run(new TestConsole(), "erase", "5", "--method", "overwrite", "--yes", "--confirm", "ERASE-X"));
        Assert.True(w.Untouched);
    }

    [Fact]
    public void Erase_ExplicitMethodNotAvailable_Returns1_Untouched()
    {
        var w = new World();
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Failed, w.Run(console, "erase", "1", "--method", "nvme-sanitize-crypto", "--yes", "--confirm", w.Phrase));
        Assert.Contains(Strings.PlanNoSteps, console.Error);
        Assert.True(w.Untouched);
    }

    [Fact]
    public void Erase_Auto_WithoutFallbackPermission_DoesNotOverwrite()
    {
        var w = new World();
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Failed, w.Run(console, "erase", "1", "--method", "auto", "--yes", "--confirm", w.Phrase));
        // The unconfirmed firmware method may be attempted (and is refused by the fake OS), but nothing is ever written.
        Assert.Equal(0, w.Raw.WriteCalls);
        Assert.Empty(w.Raw.Trims);
        Assert.DoesNotContain(EraseMethod.Overwrite.GetDisplayName() + ":", console.Out);
    }

    // ---- erase: interactive confirmation ------------------------------------------------------------------------

    [Fact]
    public void Erase_Interactive_ShowsRedWarningBoxWithDiskAndVolumes_ThenErases()
    {
        var w = new World();
        var console = new TestConsole(w.Phrase);
        Assert.Equal(ExitCodes.Success, w.Run(console, "erase", "1", "--method", "overwrite", "--verify", "full"));
        Assert.True(w.IsZero);

        var danger = string.Concat(console.Writes.Where(x => x.Tone == ConsoleTone.Danger).Select(x => x.Text));
        Assert.Contains(CliStrings.BoxTitle, danger);
        Assert.Contains("SN-ABC12345", danger);
        Assert.Contains("E: (사진, NTFS)", danger);
        Assert.Contains(w.Phrase, danger);
        Assert.Contains("+--", danger);
        Assert.Contains(Strings.OutcomeName(EraseOutcome.Succeeded), console.Out);
        Assert.Contains(Strings.VerificationName(VerificationOutcome.Passed), console.Out);
        Assert.Null(console.CancelHandler); // handler released
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void Erase_Interactive_EmptyInput_Cancels_Returns4(string? typed)
    {
        var w = new World();
        var console = typed is null ? new TestConsole() : new TestConsole(typed);
        Assert.Equal(ExitCodes.Canceled, w.Run(console, "erase", "1", "--method", "overwrite"));
        Assert.True(w.Untouched);
    }

    [Theory]
    [InlineData("y")]
    [InlineData("ERASE-")]
    [InlineData("erase-abc12345")]
    public void Erase_Interactive_WrongPhrase_Returns3_Untouched(string typed)
    {
        var w = new World();
        var console = new TestConsole(typed, w.Phrase); // a second line must not be consumed as a retry
        Assert.Equal(ExitCodes.Refused, w.Run(console, "erase", "1", "--method", "overwrite"));
        Assert.True(w.Untouched);
        Assert.Equal(1, console.ReadCalls);
    }

    // ---- erase: execution ---------------------------------------------------------------------------------------

    [Fact]
    public void Erase_NonInteractive_Overwrite_Succeeds_Returns0()
    {
        var w = new World();
        var console = new TestConsole();
        int code = w.Run(console, "erase", "1", "--method", "overwrite", "--passes", "random,zeros", "--verify", "full", "--yes", "--confirm", w.Phrase);
        Assert.Equal(ExitCodes.Success, code);
        Assert.True(w.IsZero);
        Assert.NotEmpty(w.Raw.Trims);
        Assert.Equal(0, console.ReadCalls);
        Assert.False(w.Sessions.ExclusiveOptions.Single().ForceDismount);
        Assert.Equal("", console.Error);
    }

    [Fact]
    public void Erase_NoTrim_And_ForceDismount_ArePassedThrough()
    {
        var w = new World();
        int code = w.Run(new TestConsole(), "erase", "1", "--method", "overwrite", "--no-trim", "--force-dismount", "--yes", "--confirm", w.Phrase);
        Assert.Equal(ExitCodes.Success, code);
        Assert.Empty(w.Raw.Trims);
        Assert.True(w.Sessions.ExclusiveOptions.Single().ForceDismount);
    }

    [Fact]
    public void Erase_Auto_WithFallback_OverwritesWhenNoFirmwareMethod()
    {
        var w = new World();
        var console = new TestConsole();
        int code = w.Run(console, "erase", "1", "--method", "auto", "--allow-fallback-overwrite", "--yes", "--confirm", w.Phrase);
        Assert.Equal(ExitCodes.Success, code);
        Assert.True(w.IsZero);
    }

    [Fact]
    public void Erase_DryRun_ShowsPlanAndPhrase_ChangesNothing_NeedsNoConfirmation()
    {
        var w = new World();
        var console = new TestConsole { IsInputInteractive = false };
        Assert.Equal(ExitCodes.Success, w.Run(console, "erase", "1", "--method", "overwrite", "--dry-run"));
        Assert.True(w.Untouched);
        Assert.Contains(CliStrings.PlanTitle, console.Out);
        Assert.Contains(EraseMethod.Overwrite.GetId(), console.Out);
        Assert.Contains(w.Phrase, console.Out);
        Assert.Contains(CliStrings.DryRunDone, console.Out);
    }

    [Fact]
    public void Erase_WriteFailure_Returns1_AndShowsWin32Code()
    {
        var w = new World();
        w.Sessions.ExclusiveError = new VolumeLockException(@"\\?\Volume{x}\", "FSCTL_LOCK_VOLUME", 5);
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Failed, w.Run(console, "erase", "1", "--method", "overwrite", "--yes", "--confirm", w.Phrase));
        Assert.Equal(0, w.Raw.WriteCalls);
        Assert.Contains(Strings.OutcomeName(EraseOutcome.Failed), console.Out);
        Assert.Contains("5", console.Out);
    }

    [Fact]
    public void Erase_DiskSwappedAfterConfirmation_Returns3_Untouched()
    {
        var w = new World();
        // GetDisk call 1 = PlanAsync, call 2 = ExecuteAsync re-validation: another drive now sits at index 1.
        w.Enumerator.BeforeGetDisk = call =>
        {
            if (call == 2)
            {
                w.Enumerator.Disks.Clear();
                w.Enumerator.Disks.Add(w.Disk with { SerialNumber = "OTHER-DRIVE-9" });
            }
        };
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Refused, w.Run(console, "erase", "1", "--method", "overwrite", "--yes", "--confirm", w.Phrase));
        Assert.True(w.Untouched);
        Assert.Contains(Strings.OutcomeName(EraseOutcome.Refused), console.Out);
    }

    [Theory]
    [InlineData("")]        // no serial number at all: the phrase falls back to the model
    [InlineData("--- ")]    // nothing usable in the serial number
    public void Erase_Yes_OnDiskWithoutSerial_Returns3_Untouched_ButInteractiveStillWorks(string serial)
    {
        var w = new World(d => d with { SerialNumber = serial });
        var console = new TestConsole();
        Assert.Equal(ExitCodes.Refused, w.Run(console, "erase", "1", "--method", "overwrite", "--yes", "--confirm", w.Phrase));
        Assert.True(w.Untouched);
        Assert.Contains(CliStrings.YesNeedsUniqueSerial, console.Error);

        // Interactive: the user sees model, size and volumes before typing the phrase.
        console = new TestConsole(w.Phrase);
        Assert.Equal(ExitCodes.Success, w.Run(console, "erase", "1", "--method", "overwrite"));
        Assert.True(w.IsZero);
    }

    [Fact]
    public void Erase_Yes_WhenAnotherDiskSharesTheSerialOrPhrase_Returns3_Untouched()
    {
        foreach (string otherSerial in new[] { "SN-ABC12345", "XX-ABC12345" }) // same serial; different serial, same phrase tail
        {
            var w = new World();
            w.Enumerator.Disks.Add(TestDisks.Disk(Size, BusType.Usb, index: 2, serial: otherSerial));
            var console = new TestConsole();
            Assert.Equal(ExitCodes.Refused, w.Run(console, "erase", "1", "--method", "overwrite", "--yes", "--confirm", w.Phrase));
            Assert.True(w.Untouched);
            Assert.Contains(CliStrings.YesNeedsUniqueSerial, console.Error);
        }
        var unique = new World();
        unique.Enumerator.Disks.Add(TestDisks.Disk(Size, BusType.Usb, index: 2, serial: "SN-ZZZ99999"));
        Assert.True(CliApp.HasUnambiguousPhrase(unique.Disk, unique.Enumerator.Disks));
    }

    [Fact]
    public void Erase_KeepsThePcAwake_ForExactlyTheDurationOfTheErase()
    {
        var disk = TestDisks.Disk(Size);
        int held = 0, released = 0;
        bool heldDuringErase = false;
        var service = new StubService(disk, (_, _) =>
        {
            heldDuringErase = held == 1 && released == 0;
            return Result(EraseOutcome.Succeeded);
        });
        var console = new TestConsole();
        var app = new CliApp(() => service, console, () => { held++; return new Callback(() => released++); });
        Assert.Equal(ExitCodes.Success, app.RunAsync(["erase", "1", "--method", "ata-security", "--yes", "--confirm", ConfirmationPhrase.For(disk)]).GetAwaiter().GetResult());
        Assert.True(heldDuringErase);
        Assert.Equal((1, 1), (held, released));
        Assert.DoesNotContain(CliStrings.SleepBlockFailed, console.Out);

        // Not needed for read-only commands; a failure to block is a warning, not an error.
        held = 0;
        app = new CliApp(() => service, console, () => { held++; return null; });
        Assert.Equal(ExitCodes.Success, app.RunAsync(["erase", "1", "--method", "ata-security", "--dry-run"]).GetAwaiter().GetResult());
        Assert.Equal(0, held);
        Assert.Equal(ExitCodes.Success, app.RunAsync(["erase", "1", "--method", "ata-security", "--yes", "--confirm", ConfirmationPhrase.For(disk)]).GetAwaiter().GetResult());
        Assert.Contains(CliStrings.SleepBlockFailed, console.Out);
    }

    private sealed class Callback(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    [Fact]
    public void Menu_DiskReplacedWhileAnsweringTheQuestions_Returns3_Untouched()
    {
        var w = new World();
        // The menu lists the disks (call 1 of GetDisks is not counted by BeforeGetDisk); the swap happens when the
        // user is asked for the report path, i.e. before RunEraseAsync re-enumerates.
        var console = new SwappingConsole(w, "1", "2", "1", "1", "", "ERASE-RDRIVE99", "");
        int code = new CliApp(w.Service, console.Inner).RunAsync([]).GetAwaiter().GetResult();
        Assert.Equal(ExitCodes.Refused, code);
        Assert.True(w.Untouched);
        Assert.Contains(Strings.IdentityMismatch, console.Inner.Error);
        Assert.DoesNotContain(CliStrings.BoxTitle, console.Inner.Out); // no warning box / phrase for the other disk
    }

    /// <summary>Replaces the disk behind index 1 when the 5th input line (report path) is read.</summary>
    private sealed class SwappingConsole
    {
        public TestConsole Inner { get; }
        public SwappingConsole(World w, params string[] input)
        {
            Inner = new TestConsole(input)
            {
                OnRead = call =>
                {
                    if (call != 5) return;
                    w.Enumerator.Disks.Clear();
                    w.Enumerator.Disks.Add(w.Disk with { SerialNumber = "OTHER-DRIVE99" });
                },
            };
        }
    }

    // ---- report -------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("report.json", true)]
    [InlineData("report.txt", false)]
    public void Erase_Report_IsWrittenInTheFormatOfTheExtension(string name, bool json)
    {
        string dir = Directory.CreateTempSubdirectory("secure-erase-cli-").FullName;
        try
        {
            string path = Path.Combine(dir, name);
            var w = new World();
            var console = new TestConsole();
            Assert.Equal(ExitCodes.Success, w.Run(console, "erase", "1", "--method", "overwrite", "--yes", "--confirm", w.Phrase, "--report", path));
            string text = File.ReadAllText(path);
            if (json)
            {
                using var doc = JsonDocument.Parse(text);
                Assert.True(doc.RootElement.GetProperty("success").GetBoolean());
            }
            else
            {
                Assert.Contains(Strings.ReportTitle, text);
            }
            Assert.Contains(path, console.Out);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Erase_ReportInMissingFolder_Returns2_BeforeAnythingIsTouched()
    {
        var w = new World();
        var console = new TestConsole();
        string path = Path.Combine(Path.GetTempPath(), "no-such-dir-" + Guid.NewGuid().ToString("N"), "r.json");
        Assert.Equal(ExitCodes.Usage, w.Run(console, "erase", "1", "--method", "overwrite", "--yes", "--confirm", w.Phrase, "--report", path));
        Assert.True(w.Untouched);
    }

    [Theory]
    [InlineData(@"E:\report.json", true)]
    [InlineData(@"e:\logs\report.json", true)]
    [InlineData(@"C:\mnt\data\report.json", true)]
    [InlineData(@"\\?\Volume{11111111-2222-3333-4444-555555555555}\r.txt", true)]
    [InlineData(@"\\.\Volume{11111111-2222-3333-4444-555555555555}\r.txt", true)]
    [InlineData(@"C:\report.json", false)]
    [InlineData(@"C:\mnt\database\report.json", false)]
    [InlineData(@"EE:\report.json", false)]
    public void IsPathOnDisk_DetectsEveryMountPointOfTheTarget(string path, bool expected)
    {
        var disk = new World().Disk;
        disk = disk with { Volumes = [disk.Volumes[0] with { MountPoints = [@"E:\", @"C:\mnt\data\"] }] };
        Assert.Equal(expected, CliApp.IsPathOnDisk(path, disk));
    }

    // ---- exit codes ---------------------------------------------------------------------------------------------

    [Fact]
    public void ExitCodes_MatchTheDocumentedContract()
    {
        Assert.Equal(0, CliApp.ExitCodeFor(EraseOutcome.Succeeded));
        Assert.Equal(1, CliApp.ExitCodeFor(EraseOutcome.Failed));
        Assert.Equal(3, CliApp.ExitCodeFor(EraseOutcome.Refused));
        Assert.Equal(4, CliApp.ExitCodeFor(EraseOutcome.Canceled));
        Assert.Equal(1, CliApp.ExitCodeFor((EraseOutcome)99)); // unknown is never success
        Assert.Equal(2, ExitCodes.Usage);
        Assert.Equal(5, ExitCodes.NotSupported);
    }

    // ---- Ctrl+C and result display (stub service) ---------------------------------------------------------------

    private sealed class StubService(DiskInfo disk, Func<IProgress<EraseProgress>?, CancellationToken, EraseResult> execute) : ISecureEraseService
    {
        public IPlatformEnvironment Environment { get; } = new FakeEnvironment();
        public IReadOnlyList<DiskInfo> GetDisks() => [disk];
        public EraseCapabilities GetCapabilities(DiskInfo d) => new() { Disk = d.Identity, DiskIndex = d.Index, Methods = [] };
        public string GetConfirmationPhrase(DiskInfo d) => ConfirmationPhrase.For(d);

        public Task<ErasePlan> PlanAsync(EraseRequest request, CancellationToken cancellationToken = default)
        {
            var method = request.Method == EraseMethod.Auto ? EraseMethod.AtaSecurityErase : request.Method;
            var capability = new MethodCapability { Method = method, Availability = MethodAvailability.Available };
            return Task.FromResult(new ErasePlan
            {
                Disk = disk, RequestedMethod = request.Method, Steps = [new ErasePlanStep(method, capability, "")], Safety = SafetyCheckResult.Ok,
            });
        }

        public Task<EraseResult> ExecuteAsync(EraseRequest request, IProgress<EraseProgress>? progress = null, CancellationToken cancellationToken = default) =>
            Task.Run(() => execute(progress, cancellationToken));
    }

    private static EraseResult Result(EraseOutcome outcome, params string[] critical) => new()
    {
        Outcome = outcome,
        RequestedMethod = EraseMethod.AtaSecurityErase,
        StartedAt = DateTimeOffset.UnixEpoch,
        FinishedAt = DateTimeOffset.UnixEpoch.AddSeconds(5),
        Message = "msg",
        CriticalWarnings = critical,
        DeviceStateChanged = outcome != EraseOutcome.Succeeded,
        Attempts =
        [
            new MethodAttempt
            {
                Method = EraseMethod.AtaSecurityErase,
                Outcome = outcome == EraseOutcome.Succeeded ? AttemptOutcome.Succeeded : AttemptOutcome.Failed,
                FailureMessage = outcome == EraseOutcome.Succeeded ? "" : "실패",
                Status = outcome == EraseOutcome.Succeeded ? null : new DeviceStatus { Win32Error = 1117, AtaStatus = 0x51, AtaError = 0x04 },
            },
        ],
    };

    [Fact]
    public void CtrlC_DuringFirmwareErase_RequestsCancelOnce_ThenIsIgnoredWithMessage()
    {
        var disk = TestDisks.Disk(Size);
        var console = new TestConsole();
        bool tokenCanceledAfterFirst = false;
        var service = new StubService(disk, (progress, token) =>
        {
            progress!.Report(new EraseProgress { Stage = EraseStage.FirmwareErasing, Method = EraseMethod.AtaSecurityErase });
            console.CancelHandler!();
            tokenCanceledAfterFirst = token.IsCancellationRequested;
            console.CancelHandler!();
            console.CancelHandler!();
            return Result(EraseOutcome.Succeeded);
        });
        var app = new CliApp(() => service, console);
        int code = app.RunAsync(["erase", "1", "--method", "ata-security", "--yes", "--confirm", ConfirmationPhrase.For(disk)]).GetAwaiter().GetResult();

        Assert.Equal(ExitCodes.Success, code); // the firmware erase ran to completion despite Ctrl+C
        Assert.True(tokenCanceledAfterFirst);
        Assert.Equal(1, Count(console.Out, CliStrings.CancelRequestedFirmware));
        Assert.Equal(2, Count(console.Out, CliStrings.CancelIgnoredFirmware));
        Assert.Null(console.CancelHandler);
    }

    private static int Count(string text, string part) => text.Split(part).Length - 1;

    [Fact]
    public void CtrlC_DuringOverwrite_Cancels_Returns4_AndWarnsAboutChangedDisk()
    {
        var disk = TestDisks.Disk(Size);
        var console = new TestConsole();
        var service = new StubService(disk, (progress, token) =>
        {
            progress!.Report(new EraseProgress { Stage = EraseStage.Overwriting, Method = EraseMethod.Overwrite, PassNumber = 1, PassCount = 2, Percent = 10, BytesDone = 1, BytesTotal = 10 });
            console.CancelHandler!();
            console.CancelHandler!();
            Assert.True(token.IsCancellationRequested);
            progress.Report(new EraseProgress { Stage = EraseStage.Canceled });
            return Result(EraseOutcome.Canceled);
        });
        var app = new CliApp(() => service, console);
        int code = app.RunAsync(["erase", "1", "--method", "overwrite", "--yes", "--confirm", ConfirmationPhrase.For(disk)]).GetAwaiter().GetResult();

        Assert.Equal(ExitCodes.Canceled, code);
        Assert.Equal(1, Count(console.Out, CliStrings.CancelRequested));
        Assert.Equal(1, Count(console.Out, CliStrings.CancelAlreadyRequested));
        Assert.Contains(CliStrings.ResultStateChanged, console.Out);
        Assert.Contains("1/2", console.Out); // redirected output: one progress line per stage/pass change
    }

    [Fact]
    public void FailedResult_Returns1_ShowsRawCodes_AndCriticalWarningsInRed()
    {
        var disk = TestDisks.Disk(Size);
        var console = new TestConsole();
        var service = new StubService(disk, (_, _) => Result(EraseOutcome.Failed, "드라이브에 ATA 암호가 남아 있습니다: PW123"));
        var app = new CliApp(() => service, console);
        int code = app.RunAsync(["erase", "1", "--method", "ata-security", "--yes", "--confirm", ConfirmationPhrase.For(disk)]).GetAwaiter().GetResult();

        Assert.Equal(ExitCodes.Failed, code);
        Assert.Contains("Win32=1117", console.Out);
        Assert.Contains("0x51", console.Out);
        var danger = string.Concat(console.Writes.Where(x => x.Tone == ConsoleTone.Danger).Select(x => x.Text));
        Assert.Contains("PW123", danger);
        Assert.Contains(CliStrings.CriticalWarningsTitle, danger);
        Assert.Contains(CliStrings.ResultStateChanged, danger);
    }

    [Fact]
    public void ServiceThrowingUnexpectedly_Returns1_NotSuccess()
    {
        var disk = TestDisks.Disk(Size);
        var console = new TestConsole();
        var service = new StubService(disk, (_, _) => throw new InvalidOperationException("boom"));
        var app = new CliApp(() => service, console);
        int code = app.RunAsync(["erase", "1", "--method", "overwrite", "--yes", "--confirm", ConfirmationPhrase.For(disk)]).GetAwaiter().GetResult();
        Assert.Equal(ExitCodes.Failed, code);
        Assert.Contains("boom", console.Error);
    }

    // ---- interactive menu ---------------------------------------------------------------------------------------

    [Fact]
    public void Menu_FullFlow_ListPickDiskPickMethodConfirmRun()
    {
        var w = new World();
        w.Enumerator.Disks.Add(TestDisks.Disk(Size, BusType.Nvme, index: 0, serial: "SYS-0001", ssd: true) with { IsBootDisk = true });
        // protected disk -> refused; invalid -> retry; disk 1; methods: 0 auto, 1 reinitialize (unconfirmed), 2 overwrite;
        // passes preset 3 (random x2 + zeros); verify 2 (full); no report; phrase; Enter to exit.
        var console = new TestConsole("0", "x", "1", "9", "2", "3", "2", "", w.Phrase, "");
        Assert.Equal(ExitCodes.Success, w.Run(console));
        Assert.True(w.IsZero);
        Assert.Contains(CliStrings.MenuTitle, console.Out);
        Assert.Contains(CliStrings.MenuDiskProtected(w.Enumerator.Disks[1].ProtectedReason), console.Out);
        Assert.Contains(CliStrings.BoxTitle, console.Out);
        Assert.Contains(CliStrings.MenuPressEnter, console.Out);
    }

    [Theory]
    [InlineData("q")]
    [InlineData("1|q")]
    [InlineData("1|b|q")]
    [InlineData("")]
    public void Menu_QuitAnywhere_ChangesNothing(string script)
    {
        var w = new World();
        var console = new TestConsole(script.Length == 0 ? [] : script.Split('|'));
        Assert.Equal(ExitCodes.Success, w.Run(console));
        Assert.True(w.Untouched);
    }

    [Fact]
    public void Menu_WrongPhrase_Returns3_Untouched()
    {
        var w = new World();
        var console = new TestConsole("1", "2", "1", "1", "", "ERASE-NOPE");
        Assert.Equal(ExitCodes.Refused, w.Run(console));
        Assert.True(w.Untouched);
    }

    [Fact]
    public void Menu_WithoutConsoleInput_Returns2()
    {
        var w = new World();
        var console = new TestConsole { IsInputInteractive = false };
        Assert.Equal(ExitCodes.Usage, w.Run(console));
        Assert.Equal(0, w.ServiceCreations);
    }

    [Fact]
    public void Menu_NotElevated_Returns5_AndWaitsForEnter()
    {
        var w = new World();
        w.Environment.IsElevated = false;
        var console = new TestConsole();
        Assert.Equal(ExitCodes.NotSupported, w.Run(console));
        Assert.Contains(Strings.NotElevated, console.Error);
        Assert.Equal(1, console.ReadCalls);
    }
}
