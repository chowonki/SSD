using System.Text.Json;
using SecureErase.Core;

namespace SecureErase.Tests;

public class SafetyPolicyTests
{
    private const long Size = 8 * 1024 * 1024;
    private static readonly SafetyPolicy Policy = new();
    private static readonly FakeEnvironment Env = new();

    private static EraseRequest Request(DiskInfo disk, EraseMethod method = EraseMethod.Auto) =>
        EraseRequest.For(disk, method, TestDisks.Token(disk));

    [Fact]
    public void ValidRequest_IsAllowed()
    {
        var disk = TestDisks.Disk(Size);
        Assert.Same(SafetyCheckResult.Ok, Policy.Validate(Request(disk), disk, Env));
        Assert.True(Policy.ValidateForPlanning(EraseRequest.For(disk), disk, Env).Allowed);
        Policy.EnsureAllowed(Request(disk), disk, Env);
    }

    public static TheoryData<string> ProtectionFlags => new()
    {
        "system", "boot", "pagefile", "executable", "storagespaces", "pool", "cluster", "unknown",
    };

    [Theory]
    [MemberData(nameof(ProtectionFlags))]
    public void ProtectedDisk_IsRefusedUnconditionally(string flag)
    {
        var disk = TestDisks.Disk(Size);
        disk = flag switch
        {
            "system" => disk with { IsSystemDisk = true },
            "boot" => disk with { IsBootDisk = true },
            "pagefile" => disk with { HasPageFile = true },
            "executable" => disk with { HostsRunningExecutable = true },
            "storagespaces" => disk with { BusType = BusType.StorageSpaces },
            "pool" => disk with { IsStoragePoolMember = true },
            "unknown" => disk with { IsProtectionStateUnknown = true }, // layout / descriptor / cluster query failed
            _ => disk with { IsClustered = true },
        };
        // Correct token, force dismount, every method: nothing overrides protection.
        foreach (var method in Enum.GetValues<EraseMethod>())
        {
            var request = Request(disk, method) with { ForceDismount = true, AllowOverwriteFallback = true };
            var verdict = Policy.Validate(request, disk, Env);
            Assert.False(verdict.Allowed);
            Assert.Equal(SafetyViolation.ProtectedDisk, verdict.Violation);
            Assert.Equal(disk.ProtectedReason, verdict.Message);
            Assert.Equal(SafetyViolation.ProtectedDisk, Policy.ValidateForPlanning(request, disk, Env).Violation);
        }
        var ex = Assert.Throws<SafetyViolationException>(() => Policy.EnsureAllowed(Request(disk), disk, Env));
        Assert.Equal(SafetyViolation.ProtectedDisk, ex.Violation);
    }

    [Fact]
    public void ConfirmationToken_MustMatchExactly_ButIsNotNeededForPlanning()
    {
        var disk = TestDisks.Disk(Size, serial: "ab-12 cd34ef56");
        string phrase = ConfirmationPhrase.For(disk);
        Assert.Equal("ERASE-12CD34EF56"[..6] + "CD34EF56", phrase);

        foreach (string token in new[] { "", "   ", "ERASE", phrase.ToLowerInvariant(), phrase + "X", "ERASE-" })
        {
            var verdict = Policy.Validate(EraseRequest.For(disk, EraseMethod.Overwrite, token), disk, Env);
            Assert.Equal(SafetyViolation.ConfirmationMismatch, verdict.Violation);
            Assert.Contains(phrase, verdict.Message);
            Assert.True(Policy.ValidateForPlanning(EraseRequest.For(disk, EraseMethod.Overwrite, token), disk, Env).Allowed);
        }
        Assert.True(Policy.Validate(EraseRequest.For(disk, EraseMethod.Overwrite, $"  {phrase}\t"), disk, Env).Allowed);

        // A token for another disk does not work.
        var other = TestDisks.Disk(Size, serial: "ZZZZ9999");
        Assert.False(Policy.Validate(EraseRequest.For(disk, EraseMethod.Overwrite, TestDisks.Token(other)), disk, Env).Allowed);
    }

    [Fact]
    public void Violations_AreCheckedInTheDocumentedOrder()
    {
        var disk = TestDisks.Disk(Size);
        var request = Request(disk);
        var notElevated = new FakeEnvironment { IsElevated = false };

        // Everything wrong at once → NotElevated first.
        var worst = disk with { IsBootDisk = true, IsReadOnly = true, SerialNumber = "CHANGED" };
        Assert.Equal(SafetyViolation.NotElevated, Policy.Validate(request, worst, notElevated).Violation);
        Assert.Equal(SafetyViolation.NotElevated, Policy.Validate(request, null, notElevated).Violation);
        Assert.Equal(SafetyViolation.DiskNotFound, Policy.Validate(request, null, Env).Violation);
        Assert.Equal(SafetyViolation.IdentityMismatch, Policy.Validate(request, worst, Env).Violation);
        // Identity matches, protected + read-only + bad options + bad token → Protected.
        var protectedReadOnly = disk with { IsBootDisk = true, IsReadOnly = true };
        var bad = request with { ConfirmationToken = "x", Overwrite = OverwriteOptions.Default with { ChunkSizeBytes = 1 } };
        Assert.Equal(SafetyViolation.ProtectedDisk, Policy.Validate(bad, protectedReadOnly, Env).Violation);
        Assert.Equal(SafetyViolation.ReadOnlyDisk, Policy.Validate(bad, disk with { IsReadOnly = true }, Env).Violation);
        Assert.Equal(SafetyViolation.InvalidOptions, Policy.Validate(bad, disk, Env).Violation);
        Assert.Equal(SafetyViolation.ConfirmationMismatch, Policy.Validate(bad with { Overwrite = OverwriteOptions.Default }, disk, Env).Violation);
    }

    [Fact]
    public void IdentityMismatch_ForEveryComponent()
    {
        var disk = TestDisks.Disk(Size);
        var request = Request(disk);
        Assert.Equal(SafetyViolation.IdentityMismatch, Policy.Validate(request, disk with { SerialNumber = "SN-ABC12346" }, Env).Violation);
        Assert.Equal(SafetyViolation.IdentityMismatch, Policy.Validate(request, disk with { Model = "Other" }, Env).Violation);
        Assert.Equal(SafetyViolation.IdentityMismatch, Policy.Validate(request, disk with { SizeBytes = Size + 512 }, Env).Violation);
        Assert.Equal(SafetyViolation.IdentityMismatch, Policy.Validate(request, disk with { BusType = BusType.Usb }, Env).Violation);
        Assert.Equal(SafetyViolation.IdentityMismatch, Policy.Validate(request, disk with { Index = 2 }, Env).Violation);

        // The partition-table identifier tells apart same-model disks without (or with a shared) serial number.
        var gpt = disk with { SerialNumber = "", LayoutId = "GPT:11111111-2222-3333-4444-555555555555" };
        var other = gpt with { LayoutId = "GPT:99999999-2222-3333-4444-555555555555" };
        Assert.Equal(gpt.LayoutId, gpt.Identity.LayoutId);
        Assert.True(Policy.Validate(Request(gpt), gpt, Env).Allowed);
        Assert.Equal(SafetyViolation.IdentityMismatch, Policy.Validate(Request(gpt), other, Env).Violation);
        Assert.Equal(SafetyViolation.IdentityMismatch, Policy.Validate(Request(gpt), gpt with { LayoutId = "" }, Env).Violation);
    }

    [Fact]
    public void InvalidDisk_And_InvalidOptions()
    {
        DiskInfo zero = TestDisks.Disk(0);
        Assert.Equal(SafetyViolation.InvalidDisk, Policy.Validate(Request(zero), zero, Env).Violation);
        var badSector = TestDisks.Disk(Size, logical: 0);
        Assert.Equal(SafetyViolation.InvalidDisk, Policy.Validate(Request(badSector), badSector, Env).Violation);
        var inverted = TestDisks.Disk(Size, logical: 4096, physical: 512);
        Assert.Equal(SafetyViolation.InvalidDisk, Policy.Validate(Request(inverted), inverted, Env).Violation);

        var disk = TestDisks.Disk(Size, physical: 4096);
        var noPasses = OverwriteOptions.Default with { Passes = [] };
        Assert.Equal(SafetyViolation.InvalidOptions, Policy.Validate(Request(disk, EraseMethod.Overwrite) with { Overwrite = noPasses }, disk, Env).Violation);
        Assert.Equal(SafetyViolation.InvalidOptions, Policy.Validate(Request(disk) with { Overwrite = noPasses }, disk, Env).Violation);
        // Overwrite options are irrelevant when overwrite can never run.
        Assert.True(Policy.Validate(Request(disk) with { Overwrite = noPasses, AllowOverwriteFallback = false }, disk, Env).Allowed);
        Assert.True(Policy.Validate(Request(disk, EraseMethod.AtaSecurityErase) with { Overwrite = noPasses }, disk, Env).Allowed);
        Assert.Equal(SafetyViolation.InvalidOptions, Policy.Validate(Request(disk, (EraseMethod)999), disk, Env).Violation);
        Assert.Equal(SafetyViolation.InvalidOptions, Policy.Validate(Request(disk) with { FirmwareTimeout = TimeSpan.Zero }, disk, Env).Violation);
        Assert.Equal(SafetyViolation.InvalidOptions, Policy.Validate(Request(disk) with { FirmwareVerify = (VerifyMode)9 }, disk, Env).Violation);
    }

    [Fact]
    public void Warnings_CoverRiskySituations()
    {
        var plain = TestDisks.Disk(Size, ssd: false);
        Assert.Empty(Policy.GetWarnings(plain, EraseMethod.Overwrite));

        Assert.Contains(Strings.WarnSsdOverwrite, Policy.GetWarnings(TestDisks.Disk(Size, ssd: true), EraseMethod.Overwrite));
        Assert.Contains(Strings.WarnUnknownMediaOverwrite, Policy.GetWarnings(TestDisks.Disk(Size, ssd: null), EraseMethod.Overwrite));
        Assert.DoesNotContain(Strings.WarnSsdOverwrite, Policy.GetWarnings(TestDisks.Disk(Size, ssd: true), EraseMethod.NvmeSanitizeBlockErase));
        Assert.Contains(Strings.WarnDynamicDisk, Policy.GetWarnings(plain with { IsDynamic = true }, EraseMethod.Overwrite));
        Assert.Contains(Strings.WarnOtherBootable, Policy.GetWarnings(plain with { HasOtherBootablePartition = true }, EraseMethod.Overwrite));
        Assert.Contains(Strings.WarnRemovable, Policy.GetWarnings(plain with { IsRemovable = true }, EraseMethod.Overwrite));
        Assert.Contains(Strings.WarnOffline, Policy.GetWarnings(plain with { IsOffline = true }, EraseMethod.Overwrite));
        Assert.Single(Policy.GetWarnings(plain with { BusType = BusType.Iscsi }, EraseMethod.Overwrite));
        Assert.Contains(Strings.WarnFirmwareNoCancel, Policy.GetWarnings(plain, EraseMethod.AtaSecurityErase));
        Assert.Contains(Strings.WarnAtaSecurityErase, Policy.GetWarnings(plain, EraseMethod.AtaSecurityEraseEnhanced));
        Assert.Contains(Strings.WarnNvmeSanitizeWholeSubsystem, Policy.GetWarnings(plain, EraseMethod.NvmeSanitizeCryptoErase));
        Assert.Contains(Strings.WarnReinitialize, Policy.GetWarnings(plain, EraseMethod.WindowsReinitializeMedia));

        var spanned = new VolumeInfo { VolumeGuidPath = @"\\?\Volume{1}\", MountPoints = [@"E:\"], DiskIndexes = [1, 3] };
        var warnings = Policy.GetWarnings(plain with { Volumes = [spanned] }, EraseMethod.Overwrite);
        Assert.Contains(warnings, w => w.Contains("E:") && w.Contains(Strings.DiskLabel(3)));
        Assert.Equal(2, warnings.Count); // spanning + "volumes will be lost"
    }
}

public class EraseMethodPlannerTests
{
    private const long Size = 8 * 1024 * 1024;
    private static readonly EraseMethodPlanner Planner = new();
    private static readonly FakeEnvironment Env = new();

    private static EraseCapabilities Caps(DiskInfo disk, params (EraseMethod Method, MethodAvailability Availability)[] overrides)
    {
        var map = overrides.ToDictionary(o => o.Method, o => o.Availability);
        return new EraseCapabilities
        {
            Disk = disk.Identity,
            DiskIndex = disk.Index,
            Methods = EraseMethods.AllConcrete.Select(m => new MethodCapability
            {
                Method = m,
                Availability = map.TryGetValue(m, out var a) ? a : (m == EraseMethod.Overwrite ? MethodAvailability.Available : MethodAvailability.NotSupported),
                EstimatedDuration = m == EraseMethod.NvmeSanitizeBlockErase ? TimeSpan.FromMinutes(3) : null,
            }).ToArray(),
        };
    }

    private static ErasePlan Plan(EraseCapabilities caps, EraseMethod method = EraseMethod.Auto, bool fallback = true, SafetyCheckResult? safety = null)
    {
        var disk = TestDisks.Disk(Size);
        return Planner.CreatePlan(disk, caps, EraseRequest.For(disk, method) with { AllowOverwriteFallback = fallback }, safety ?? SafetyCheckResult.Ok, Env);
    }

    [Fact]
    public void Auto_UsesPreferenceOrder_RegardlessOfCapabilityOrder()
    {
        var disk = TestDisks.Disk(Size);
        var all = EraseMethods.AllConcrete.Select(m => (m, MethodAvailability.Available)).Reverse().ToArray();
        var caps = Caps(disk, all);
        caps = caps with { Methods = caps.Methods.Reverse().ToArray() };
        var plan = Plan(caps);
        Assert.Equal(EraseMethods.AutoPreferenceOrder.Append(EraseMethod.Overwrite), plan.Steps.Select(s => s.Method));
        Assert.True(plan.IsExecutable);
        Assert.Empty(plan.Skipped);
        Assert.All(plan.Steps, s => Assert.NotEqual("", s.Rationale));
        // crypto erase > block erase > format > ... > security erase enhanced > normal > reinitialize > overwrite
        var order = plan.Steps.Select(s => s.Method).ToList();
        Assert.True(order.IndexOf(EraseMethod.NvmeSanitizeCryptoErase) < order.IndexOf(EraseMethod.NvmeSanitizeBlockErase));
        Assert.True(order.IndexOf(EraseMethod.AtaSanitizeCryptoScramble) < order.IndexOf(EraseMethod.AtaSanitizeBlockErase));
        Assert.True(order.IndexOf(EraseMethod.AtaSanitizeBlockErase) < order.IndexOf(EraseMethod.AtaSecurityEraseEnhanced));
        Assert.True(order.IndexOf(EraseMethod.AtaSecurityEraseEnhanced) < order.IndexOf(EraseMethod.AtaSecurityErase));
        Assert.True(order.IndexOf(EraseMethod.AtaSecurityErase) < order.IndexOf(EraseMethod.WindowsReinitializeMedia));
        Assert.Equal(EraseMethod.Overwrite, order[^1]);
    }

    [Fact]
    public void Auto_SkipsBlockedUnknownAndUnsupported_KeepsUnconfirmed()
    {
        var disk = TestDisks.Disk(Size);
        var plan = Plan(Caps(disk,
            (EraseMethod.NvmeSanitizeCryptoErase, MethodAvailability.Blocked),
            (EraseMethod.NvmeSanitizeBlockErase, MethodAvailability.AvailableUnconfirmed),
            (EraseMethod.NvmeFormatCryptoErase, MethodAvailability.Unknown),
            (EraseMethod.AtaSecurityErase, MethodAvailability.Available)));

        Assert.Equal([EraseMethod.NvmeSanitizeBlockErase, EraseMethod.AtaSecurityErase, EraseMethod.Overwrite], plan.Steps.Select(s => s.Method));
        Assert.Contains(plan.Skipped, s => s.Method == EraseMethod.NvmeSanitizeCryptoErase);
        Assert.Contains(plan.Skipped, s => s.Method == EraseMethod.NvmeFormatCryptoErase);
        Assert.Equal(7, plan.Skipped.Count);
        Assert.Equal(TimeSpan.FromMinutes(3), plan.EstimatedDuration);
        Assert.Contains(plan.Warnings, w => w == Strings.PlanFirstStepUnconfirmed(EraseMethod.NvmeSanitizeBlockErase.GetDisplayName()));
        Assert.Contains(Strings.PlanFallbackNotice, plan.Warnings);
    }

    [Fact]
    public void Auto_NoFirmwareMethod_FallsBackToOverwriteOnly_WhenAllowed()
    {
        var disk = TestDisks.Disk(Size);
        var plan = Plan(Caps(disk));
        Assert.Equal([EraseMethod.Overwrite], plan.Steps.Select(s => s.Method));
        Assert.Contains(Strings.PlanNoFirmwareMethod, plan.Warnings);

        var noFallback = Plan(Caps(disk), fallback: false);
        Assert.Empty(noFallback.Steps);
        Assert.False(noFallback.IsExecutable);
        Assert.Contains(noFallback.Skipped, s => s.Method == EraseMethod.Overwrite && s.BlockReasonText == Strings.PlanOverwriteFallbackDisabled);
        Assert.Contains(Strings.PlanNoSteps, noFallback.Warnings);
    }

    [Fact]
    public void Auto_FallbackNotAllowed_NeverContainsOverwrite()
    {
        var disk = TestDisks.Disk(Size);
        var plan = Plan(Caps(disk, (EraseMethod.AtaSecurityErase, MethodAvailability.Available)), fallback: false);
        Assert.Equal([EraseMethod.AtaSecurityErase], plan.Steps.Select(s => s.Method));
    }

    [Fact]
    public void Auto_OverwriteBlocked_IsSkipped()
    {
        var disk = TestDisks.Disk(Size);
        var plan = Plan(Caps(disk, (EraseMethod.Overwrite, MethodAvailability.Blocked)));
        Assert.Empty(plan.Steps);
        Assert.Contains(plan.Skipped, s => s.Method == EraseMethod.Overwrite);
    }

    [Fact]
    public void ExplicitMethod_IsNeverReplaced()
    {
        var disk = TestDisks.Disk(Size);
        var caps = Caps(disk, (EraseMethod.AtaSecurityErase, MethodAvailability.Blocked), (EraseMethod.NvmeSanitizeBlockErase, MethodAvailability.Available));

        var blocked = Plan(caps, EraseMethod.AtaSecurityErase);
        Assert.Empty(blocked.Steps);
        Assert.Equal(EraseMethod.AtaSecurityErase, Assert.Single(blocked.Skipped).Method);
        Assert.False(blocked.IsExecutable);

        var ok = Plan(caps, EraseMethod.NvmeSanitizeBlockErase);
        Assert.Equal(EraseMethod.NvmeSanitizeBlockErase, Assert.Single(ok.Steps).Method);
        Assert.Empty(ok.Skipped);

        var overwrite = Plan(caps, EraseMethod.Overwrite, fallback: false);
        Assert.Equal(EraseMethod.Overwrite, Assert.Single(overwrite.Steps).Method);
    }

    [Fact]
    public void RefusedSafety_ProducesNoSteps()
    {
        var disk = TestDisks.Disk(Size);
        var refusal = SafetyCheckResult.Refuse(SafetyViolation.ProtectedDisk, "no");
        var plan = Plan(Caps(disk, (EraseMethod.AtaSecurityErase, MethodAvailability.Available)), safety: refusal);
        Assert.Empty(plan.Steps);
        Assert.Same(refusal, plan.Safety);
        Assert.False(plan.IsExecutable);
    }
}

public class SecureEraseServiceTests
{
    private const int Size = 2 * 1024 * 1024;

    private sealed class World
    {
        public FakeEnumerator Enumerator { get; } = new();
        public FakeEnvironment Environment { get; } = new();
        public FakeRawDisk Raw { get; }
        public FakeSessionFactory Sessions { get; }
        public DiskInfo Disk { get; set; }
        public List<IFirmwareEraser> Erasers { get; } = [];
        public ProgressList Progress { get; } = new();
        public OverwriteOptions Overwrite { get; set; } = new() { ChunkSizeBytes = 64 * 1024, Verify = VerifyMode.Full };
        public Func<ReinitializeMediaOptions?, Win32Result> Reinitialize { get; set; } = _ => new Win32Result(1);
        public IAtaPassThrough Ata { get; set; } = FakeAta.Unsupported();
        public INvmeDevice? Nvme { get; set; }

        public World(BusType bus = BusType.Sata)
        {
            Disk = TestDisks.Disk(Size, bus);
            Raw = new FakeRawDisk(Size);
            Raw.FillRandom(42);
            Enumerator.Disks.Add(Disk);
            Sessions = new FakeSessionFactory
            {
                Create = (disk, exclusive) => new FakeSession
                {
                    Disk = disk, RawDisk = Raw, IsExclusive = exclusive, OnReinitialize = o => Reinitialize(o), Ata = Ata, Nvme = Nvme,
                },
            };
        }

        public PlatformServices Platform => new(Enumerator, Sessions, Environment);

        public SecureEraseService Service() =>
            new(Platform, new SafetyPolicy(), new EraseMethodPlanner(), Erasers, new OverwriteEngine());

        public EraseRequest Request(EraseMethod method = EraseMethod.Auto, bool fallback = true) =>
            EraseRequest.For(Disk, method, TestDisks.Token(Disk)) with { Overwrite = Overwrite, AllowOverwriteFallback = fallback };

        public EraseResult Run(EraseRequest? request = null, CancellationToken ct = default) =>
            Service().ExecuteAsync(request ?? Request(), Progress, ct).GetAwaiter().GetResult();

        public bool DiskUntouched => Raw.WriteCalls == 0 && Raw.Trims.Count == 0;
        public bool DiskIsZero => Raw.Data.AsSpan().IndexOfAnyExcept((byte)0) < 0;

        public FakeEraser AddEraser(EraseMethodFamily family, EraseMethod method, Func<IDiskSession, EraseMethod, MethodAttempt> execute,
            MethodAvailability availability = MethodAvailability.Available)
        {
            var eraser = new FakeEraser(family) { OnExecute = execute }.With(method, availability);
            Erasers.Add(eraser);
            return eraser;
        }
    }

    private static void AssertTerminalOnceAndLast(ProgressList progress, EraseStage expected)
    {
        Assert.NotEmpty(progress.Items);
        Assert.Equal(expected, progress.Items[^1].Stage);
        Assert.Single(progress.Items, p => p.IsTerminal);
    }

    // ---- refusals --------------------------------------------------------------------------------------------

    [Fact]
    public void ProtectedDisk_IsRefused_WithoutOpeningAnything()
    {
        var w = new World();
        w.Disk = w.Disk with { IsBootDisk = true };
        w.Enumerator.Disks[0] = w.Disk;
        var eraser = w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Succeeded, true));

        var result = w.Run(w.Request() with { ForceDismount = true });

        Assert.Equal(EraseOutcome.Refused, result.Outcome);
        Assert.False(result.Success);
        Assert.Equal(3, result.ExitCode);
        Assert.Equal(SafetyViolation.ProtectedDisk, result.Refusal!.Violation);
        Assert.Equal(result.Refusal.Message, result.Message);
        Assert.Empty(w.Sessions.QuerySessions);
        Assert.Empty(w.Sessions.ExclusiveOptions);
        Assert.Equal(0, eraser.ProbeCalls);
        Assert.Empty(eraser.Executed);
        Assert.True(w.DiskUntouched);
        Assert.Empty(result.Attempts);
        Assert.False(result.DeviceStateChanged);
        Assert.Null(result.MethodUsed);
        AssertTerminalOnceAndLast(w.Progress, EraseStage.Failed);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ERASE-WRONG")]
    [InlineData("erase-abc12345")]
    public void WrongConfirmation_IsRefused(string token)
    {
        var w = new World();
        var result = w.Run(w.Request() with { ConfirmationToken = token });
        Assert.Equal(EraseOutcome.Refused, result.Outcome);
        Assert.Equal(SafetyViolation.ConfirmationMismatch, result.Refusal!.Violation);
        Assert.Empty(w.Sessions.ExclusiveOptions);
        Assert.True(w.DiskUntouched);
    }

    [Fact]
    public void NotElevated_DiskMissing_IdentityChanged_AreRefused()
    {
        var w = new World();
        w.Environment.IsElevated = false;
        Assert.Equal(SafetyViolation.NotElevated, w.Run().Refusal!.Violation);

        w = new World();
        var request = w.Request();
        w.Enumerator.Disks.Clear();
        var result = w.Run(request);
        Assert.Equal(SafetyViolation.DiskNotFound, result.Refusal!.Violation);
        Assert.Null(result.Disk);

        // The disk number now points at a different device (hot-plug between selection and execution).
        w = new World();
        request = w.Request();
        w.Enumerator.Disks[0] = w.Disk with { SerialNumber = "OTHER-DISK-0001" };
        result = w.Run(request);
        Assert.Equal(EraseOutcome.Refused, result.Outcome);
        Assert.Equal(SafetyViolation.IdentityMismatch, result.Refusal!.Violation);
        Assert.True(w.DiskUntouched);
    }

    [Fact]
    public void DiskSwappedBetweenValidationAndLock_IsRefused_BeforeAnyLock()
    {
        var w = new World();
        var request = w.Request();
        w.Enumerator.BeforeGetDisk = call =>
        {
            if (call == 2) w.Enumerator.Disks[0] = w.Disk with { SerialNumber = "SWAPPED-0002", IsBootDisk = true };
        };
        var result = w.Run(request);
        Assert.Equal(EraseOutcome.Refused, result.Outcome);
        Assert.Equal(SafetyViolation.IdentityMismatch, result.Refusal!.Violation);
        Assert.Empty(w.Sessions.ExclusiveOptions);
        Assert.True(w.DiskUntouched);
        Assert.Equal(2, w.Enumerator.GetDiskCalls);
    }

    [Fact]
    public void OpenedDeviceHasDifferentSize_IsFailure_NothingWritten()
    {
        var w = new World();
        var small = new FakeRawDisk(Size / 2);
        var factory = new FakeSessionFactory { Create = (d, x) => new FakeSession { Disk = d, RawDisk = small, IsExclusive = x } };
        var service = new SecureEraseService(new PlatformServices(w.Enumerator, factory, w.Environment), new SafetyPolicy(), new EraseMethodPlanner(), [], new OverwriteEngine());
        var result = service.ExecuteAsync(w.Request()).GetAwaiter().GetResult();
        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        Assert.Equal(0, small.WriteCalls);
        Assert.True(factory.ExclusiveSessions[0].Disposed);
        Assert.Empty(result.Attempts);
    }

    // ---- overwrite through the service -------------------------------------------------------------------------

    [Fact]
    public void Overwrite_Succeeds_FinalizesAndReleases()
    {
        var w = new World();
        var result = w.Run(w.Request(EraseMethod.Overwrite));

        Assert.True(result.Success);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(EraseMethod.Overwrite, result.MethodUsed);
        Assert.Equal(EraseMethod.Overwrite, result.RequestedMethod);
        Assert.Equal(SanitizationLevel.Clear, result.SanitizationLevel);
        Assert.Equal(VerificationOutcome.Passed, result.Verification);
        Assert.Equal(TrimOutcome.Succeeded, result.Trim);
        Assert.True(result.DeviceStateChanged);
        Assert.True(w.DiskIsZero);
        var session = Assert.Single(w.Sessions.ExclusiveSessions);
        Assert.Equal(1, session.DeleteLayoutCalls);
        Assert.Equal(1, session.UpdatePropertiesCalls);
        Assert.True(session.Disposed);
        Assert.All(w.Sessions.QuerySessions, s => Assert.True(s.Disposed));
        Assert.False(w.Sessions.ExclusiveOptions[0].ForceDismount);
        Assert.Equal(w.Disk, result.Disk);
        Assert.True(result.FinishedAt >= result.StartedAt);
        Assert.NotEqual("", result.Message);

        foreach (string step in new[] { "validate.ok", "plan", "volume.lock", "volume.dismount", "disk.open", "overwrite.pass.start", "overwrite.verify.done", "finalize.delete-layout", "disk.close", "result" })
            Assert.Contains(result.Log, e => e.Step == step);
        AssertTerminalOnceAndLast(w.Progress, EraseStage.Completed);
        var stages = w.Progress.Items.Select(p => p.Stage).Distinct().ToList();
        Assert.Equal(
            [EraseStage.Validating, EraseStage.Probing, EraseStage.PreparingDisk, EraseStage.Overwriting, EraseStage.Verifying, EraseStage.Trimming, EraseStage.Finalizing, EraseStage.Completed],
            stages);
    }

    [Fact]
    public void Overwrite_BadSector_IsFailure_WithExitCode1_AndNoFinalize()
    {
        var w = new World();
        w.Raw.WriteFault = (offset, len) => offset <= 4096 && 4096 < offset + len ? 23 : null;
        var result = w.Run(w.Request(EraseMethod.Overwrite));

        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        Assert.Equal(1, result.ExitCode);
        Assert.Null(result.MethodUsed);
        Assert.Equal(SanitizationLevel.Unknown, result.SanitizationLevel);
        Assert.True(result.DeviceStateChanged);
        Assert.Single(result.Attempts[0].UnwrittenRanges);
        var session = w.Sessions.ExclusiveSessions[0];
        Assert.Equal(0, session.DeleteLayoutCalls);
        Assert.True(session.Disposed);
        AssertTerminalOnceAndLast(w.Progress, EraseStage.Failed);
    }

    [Fact]
    public void ForceDismount_IsPassedThrough_LockFailureLeavesDiskUntouched()
    {
        var w = new World();
        w.Run(w.Request(EraseMethod.Overwrite) with { ForceDismount = true });
        Assert.True(w.Sessions.ExclusiveOptions[0].ForceDismount);

        w = new World();
        w.Sessions.ExclusiveError = new VolumeLockException(@"\\?\Volume{1}\", "FSCTL_LOCK_VOLUME", 5);
        var result = w.Run(w.Request(EraseMethod.Overwrite));
        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        Assert.False(result.DeviceStateChanged);
        Assert.True(w.DiskUntouched);
        Assert.Contains(result.Log, e => e.Step == "volume.lock" && e.Status!.Win32Error == 5);
        Assert.Contains("Volume{1}", result.Message);

        w = new World();
        w.Sessions.ExclusiveError = new Win32IoException("CreateFile", 32);
        result = w.Run(w.Request(EraseMethod.Overwrite));
        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        Assert.Contains(result.Log, e => e.Step == "disk.open" && e.Status!.Win32Error == 32);
    }

    [Fact]
    public void SafetyViolationFromOpenExclusive_IsRefused_NotAnUnexpectedFailure()
    {
        // The Windows session factory re-validates the disk behind the handle and throws SafetyViolationException.
        var w = new World();
        w.Sessions.ExclusiveError = new SafetyViolationException(
            SafetyCheckResult.Refuse(SafetyViolation.IdentityMismatch, Strings.IdentityMismatch));
        var result = w.Run(w.Request(EraseMethod.Overwrite));
        Assert.Equal(EraseOutcome.Refused, result.Outcome);
        Assert.Equal(3, result.ExitCode);
        Assert.Equal(SafetyViolation.IdentityMismatch, result.Refusal!.Violation);
        Assert.False(result.DeviceStateChanged);
        Assert.True(w.DiskUntouched);
        Assert.DoesNotContain(result.Log, e => e.Step == "service.error");
    }

    // ---- cancellation ----------------------------------------------------------------------------------------

    [Fact]
    public void CanceledBeforeStart_TouchesNothing()
    {
        var w = new World();
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var result = w.Run(ct: cts.Token);
        Assert.Equal(EraseOutcome.Canceled, result.Outcome);
        Assert.Equal(4, result.ExitCode);
        Assert.False(result.DeviceStateChanged);
        Assert.True(w.DiskUntouched);
        Assert.Empty(w.Sessions.ExclusiveOptions);
        AssertTerminalOnceAndLast(w.Progress, EraseStage.Canceled);
    }

    [Fact]
    public void CanceledDuringOverwrite_ReportsPartialDestruction()
    {
        var w = new World();
        using var cts = new CancellationTokenSource();
        w.Raw.OnWrite = (offset, _) => { if (offset >= Size / 2) cts.Cancel(); };
        var result = w.Run(w.Request(EraseMethod.Overwrite), cts.Token);
        Assert.Equal(EraseOutcome.Canceled, result.Outcome);
        Assert.True(result.DeviceStateChanged);
        Assert.False(w.DiskIsZero);
        Assert.Equal(0, w.Sessions.ExclusiveSessions[0].DeleteLayoutCalls);
        Assert.True(w.Sessions.ExclusiveSessions[0].Disposed);
        AssertTerminalOnceAndLast(w.Progress, EraseStage.Canceled);
    }

    // ---- firmware + fallback chain -----------------------------------------------------------------------------

    [Fact]
    public void Firmware_Succeeds_WhenDeviceConfirms_AndReadBackShowsDataGone()
    {
        var w = new World(BusType.Nvme);
        var eraser = w.AddEraser(EraseMethodFamily.Nvme, EraseMethod.NvmeSanitizeBlockErase, (s, m) =>
        {
            Assert.True(s.IsExclusive);
            w.Raw.Fill(0);
            return FakeEraser.Attempt(m, AttemptOutcome.Succeeded, changed: true);
        });
        var result = w.Run(w.Request() with { FirmwareTimeout = TimeSpan.FromMinutes(9) });

        Assert.True(result.Success);
        Assert.Equal(EraseMethod.NvmeSanitizeBlockErase, result.MethodUsed);
        Assert.Equal(EraseMethod.Auto, result.RequestedMethod);
        Assert.Equal(SanitizationLevel.Purge, result.SanitizationLevel);
        Assert.Equal(VerificationOutcome.Passed, result.Verification);
        Assert.Equal(TrimOutcome.NotRequested, result.Trim);
        Assert.Single(result.Attempts);
        Assert.Equal(0, w.Raw.WriteCalls); // overwrite fallback did not run
        Assert.Equal(TimeSpan.FromMinutes(9), eraser.LastTimeout);
        Assert.Equal(1, w.Sessions.ExclusiveSessions[0].DeleteLayoutCalls);
        AssertTerminalOnceAndLast(w.Progress, EraseStage.Completed);
        Assert.Contains(w.Progress.Items, p => p.Stage == EraseStage.FirmwareErasing);
    }

    [Fact]
    public void Firmware_DeviceSaysDone_ButDataIsStillThere_IsNotSuccess()
    {
        var w = new World(BusType.Nvme);
        w.AddEraser(EraseMethodFamily.Nvme, EraseMethod.NvmeSanitizeBlockErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Succeeded, changed: true));

        var result = w.Run(w.Request(fallback: false));

        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        Assert.Null(result.MethodUsed);
        Assert.Equal(VerificationOutcome.Failed, result.Verification);
        Assert.Equal(AttemptOutcome.Failed, result.Attempts[0].Outcome);
        Assert.Equal(SanitizationLevel.Unknown, result.SanitizationLevel);
        Assert.Equal(0, w.Sessions.ExclusiveSessions[0].DeleteLayoutCalls);
    }

    [Fact]
    public void Firmware_FailedVerification_FallsBackToOverwrite_WhenAllowed()
    {
        var w = new World(BusType.Nvme);
        w.AddEraser(EraseMethodFamily.Nvme, EraseMethod.NvmeSanitizeBlockErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Succeeded, changed: true));
        var result = w.Run();
        Assert.True(result.Success);
        Assert.Equal(EraseMethod.Overwrite, result.MethodUsed);
        Assert.Equal([AttemptOutcome.Failed, AttemptOutcome.Succeeded], result.Attempts.Select(a => a.Outcome));
        Assert.True(w.DiskIsZero);
    }

    [Fact]
    public void Firmware_VerifyNone_TrustsTheDeviceConfirmation()
    {
        var w = new World(BusType.Nvme);
        w.AddEraser(EraseMethodFamily.Nvme, EraseMethod.NvmeSanitizeBlockErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Succeeded, changed: true));
        var result = w.Run(w.Request() with { FirmwareVerify = VerifyMode.None });
        Assert.True(result.Success);
        Assert.Equal(VerificationOutcome.NotRequested, result.Verification);
        Assert.Empty(w.Raw.Reads);
    }

    [Fact]
    public void Firmware_BlankDisk_VerificationInconclusive_StillSucceeds_AndSaysSo()
    {
        var w = new World(BusType.Nvme);
        w.Raw.Fill(0);
        w.AddEraser(EraseMethodFamily.Nvme, EraseMethod.NvmeSanitizeBlockErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Succeeded, changed: true));
        var result = w.Run();
        Assert.True(result.Success);
        Assert.Equal(VerificationOutcome.Inconclusive, result.Verification);
        Assert.Equal(EraseMethod.NvmeSanitizeBlockErase, result.MethodUsed);
    }

    [Fact]
    public void Auto_TriesMethodsInOrder_FallsThroughRefusals_ToOverwrite()
    {
        var w = new World();
        var nvme = new FakeEraser(EraseMethodFamily.Nvme).With(EraseMethod.NvmeSanitizeCryptoErase, MethodAvailability.NotSupported, CapabilityBlockReason.WrongProtocol);
        var ata = new FakeEraser(EraseMethodFamily.Ata) { OnExecute = (_, m) => FakeEraser.Attempt(m, AttemptOutcome.NotAttempted, message: "refused") }
            .With(EraseMethod.AtaSanitizeBlockErase, MethodAvailability.AvailableUnconfirmed, CapabilityBlockReason.RestrictedByOperatingSystem)
            .With(EraseMethod.AtaSecurityEraseEnhanced, MethodAvailability.Blocked, CapabilityBlockReason.AtaSecurityFrozen)
            .With(EraseMethod.AtaSecurityErase, MethodAvailability.AvailableUnconfirmed, CapabilityBlockReason.RestrictedByOperatingSystem);
        var reinit = new FakeEraser(EraseMethodFamily.ReinitializeMedia) { OnExecute = (_, m) => FakeEraser.Attempt(m, AttemptOutcome.NotAttempted, message: "refused") }
            .With(EraseMethod.WindowsReinitializeMedia, MethodAvailability.AvailableUnconfirmed);
        w.Erasers.AddRange([nvme, ata, reinit]);

        var result = w.Run();

        Assert.True(result.Success);
        Assert.Equal(EraseMethod.Overwrite, result.MethodUsed);
        Assert.Equal(
            [EraseMethod.AtaSanitizeBlockErase, EraseMethod.AtaSecurityErase, EraseMethod.WindowsReinitializeMedia, EraseMethod.Overwrite],
            result.Attempts.Select(a => a.Method));
        Assert.Equal([EraseMethod.AtaSanitizeBlockErase, EraseMethod.AtaSecurityErase], ata.Executed);
        Assert.Empty(nvme.Executed);                       // not supported → never executed
        Assert.DoesNotContain(EraseMethod.AtaSecurityEraseEnhanced, ata.Executed); // reported blocked → never executed
        Assert.Equal(SanitizationLevel.Clear, result.SanitizationLevel);
        Assert.True(w.DiskIsZero);
        Assert.Contains(result.Log, e => e.Step == "plan.skipped" && e.Method == EraseMethod.AtaSecurityEraseEnhanced);
    }

    [Fact]
    public void Auto_FallbackNotAllowed_RefusedFirmware_IsFailure_DiskUntouched()
    {
        var w = new World();
        w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.NotAttempted, message: "Windows refused"),
            MethodAvailability.AvailableUnconfirmed);
        var result = w.Run(w.Request(fallback: false));

        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        Assert.Equal(1, result.ExitCode);
        Assert.False(result.DeviceStateChanged);
        Assert.True(w.DiskUntouched);
        Assert.Single(result.Attempts);
        Assert.Contains("Windows refused", result.Message);
        Assert.Equal(0, w.Sessions.ExclusiveSessions[0].DeleteLayoutCalls);
    }

    [Fact]
    public void ExplicitMethod_Refused_IsNeverReplacedByOverwrite()
    {
        var w = new World();
        w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.NotAttempted));
        var result = w.Run(w.Request(EraseMethod.AtaSecurityErase, fallback: true));
        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        Assert.True(w.DiskUntouched);
        Assert.Single(result.Attempts);
    }

    [Fact]
    public void ExplicitMethod_ReportedBlocked_IsNotExecuted_AndNothingIsLocked()
    {
        var w = new World();
        var eraser = new FakeEraser(EraseMethodFamily.Ata) { OnExecute = (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Succeeded, true) }
            .With(EraseMethod.AtaSecurityErase, MethodAvailability.Blocked, CapabilityBlockReason.AtaSecurityFrozen);
        w.Erasers.Add(eraser);
        var result = w.Run(w.Request(EraseMethod.AtaSecurityErase));
        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        Assert.Empty(eraser.Executed);
        Assert.Empty(result.Attempts);
        Assert.Empty(w.Sessions.ExclusiveOptions);
        Assert.Contains(Strings.BlockReasonText(CapabilityBlockReason.AtaSecurityFrozen), result.Message);
        Assert.False(result.DeviceStateChanged);
    }

    [Fact]
    public void FailedAttempt_ThatBlocksFallback_StopsTheChain_AndSurfacesCriticalWarnings()
    {
        var w = new World();
        w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase,
            (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Failed, changed: true, blocks: true, message: "password left", "PASSWORD WARNING"));
        var result = w.Run();
        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        Assert.Single(result.Attempts);
        Assert.Equal(0, w.Raw.WriteCalls);
        Assert.Equal(["PASSWORD WARNING"], result.CriticalWarnings);
        Assert.True(result.DeviceStateChanged);
        Assert.Contains(result.Log, e => e.Step == "step.blocked");
    }

    [Fact]
    public void FailedAttempt_WithoutBlock_FallsBack()
    {
        var w = new World();
        w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Failed, changed: true, message: "aborted"));
        var result = w.Run();
        Assert.True(result.Success);
        Assert.Equal(EraseMethod.Overwrite, result.MethodUsed);
        Assert.Equal(2, result.Attempts.Count);
    }

    [Fact]
    public void EraserThrows_IsFailure_NoFallback_NoException()
    {
        var w = new World();
        w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, _) => throw new InvalidOperationException("eraser exploded"));
        var result = w.Run();

        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        var attempt = Assert.Single(result.Attempts);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        Assert.Contains("eraser exploded", attempt.FailureMessage);
        Assert.Equal(0, w.Raw.WriteCalls); // unknown device state: do not pile an overwrite on top
        Assert.NotEmpty(result.CriticalWarnings);
        Assert.True(w.Sessions.ExclusiveSessions[0].Disposed);
        AssertTerminalOnceAndLast(w.Progress, EraseStage.Failed);
    }

    [Fact]
    public void EraserLies_AboutMethodOrSuccess_IsNotTrusted()
    {
        var w = new World();
        w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, _) => FakeEraser.Attempt(EraseMethod.Overwrite, AttemptOutcome.Succeeded, true));
        Assert.Equal(EraseOutcome.Failed, w.Run(w.Request(fallback: false)).Outcome);

        w = new World();
        w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, m) =>
            FakeEraser.Attempt(m, AttemptOutcome.Succeeded, true) with { Verification = VerificationOutcome.Failed });
        var result = w.Run(w.Request(fallback: false) with { FirmwareVerify = VerifyMode.None });
        Assert.Equal(EraseOutcome.Failed, result.Outcome);
    }

    [Fact]
    public void FirmwareCanceled_StopsEverything()
    {
        var w = new World();
        w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Canceled));
        var result = w.Run();
        Assert.Equal(EraseOutcome.Canceled, result.Outcome);
        Assert.Equal(0, w.Raw.WriteCalls);
    }

    [Fact]
    public void ProbeThrows_MethodsBecomeUnknown_OverwriteStillWorks()
    {
        var w = new World();
        var eraser = new FakeEraser(EraseMethodFamily.Ata) { ProbeThrows = new InvalidOperationException("probe bug") };
        w.Erasers.Add(eraser);
        var caps = w.Service().GetCapabilities(w.Disk);
        Assert.Equal(EraseMethods.AllConcrete, caps.Methods.Select(m => m.Method));
        Assert.Equal(MethodAvailability.Unknown, caps.Get(EraseMethod.AtaSecurityErase).Availability);
        Assert.Equal(MethodAvailability.Available, caps.Get(EraseMethod.Overwrite).Availability);
        Assert.Contains(caps.ProbeLog, e => e.Level == EraseLogLevel.Error);
        Assert.True(w.Run().Success);
    }

    // ---- capabilities / planning (dry run) ---------------------------------------------------------------------

    [Fact]
    public void GetCapabilities_ProtectedDisk_AllBlocked_DeviceNotTouched()
    {
        var w = new World();
        var eraser = w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Succeeded));
        var caps = w.Service().GetCapabilities(w.Disk with { HasPageFile = true });
        Assert.Equal(10, caps.Methods.Count);
        Assert.All(caps.Methods, m => Assert.Equal(MethodAvailability.Blocked, m.Availability));
        Assert.All(caps.Methods, m => Assert.NotEqual("", m.BlockReasonText));
        Assert.Empty(caps.Selectable);
        Assert.Empty(w.Sessions.QuerySessions);
        Assert.Equal(0, eraser.ProbeCalls);
    }

    [Fact]
    public void GetCapabilities_UsesQuerySession_ReportsEveryMethod_ReadOnlyBlocksAll()
    {
        var w = new World();
        w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Succeeded));
        var caps = w.Service().GetCapabilities(w.Disk);
        Assert.Equal(EraseMethods.AllConcrete, caps.Methods.Select(m => m.Method));
        Assert.Equal(w.Disk.Identity, caps.Disk);
        Assert.Equal([EraseMethod.AtaSecurityErase, EraseMethod.Overwrite], caps.Selectable.Select(c => c.Method));
        var session = Assert.Single(w.Sessions.QuerySessions);
        Assert.False(session.IsExclusive);
        Assert.True(session.Disposed);
        Assert.Empty(w.Sessions.ExclusiveOptions);

        caps = w.Service().GetCapabilities(w.Disk with { IsReadOnly = true });
        Assert.Empty(caps.Selectable);
        Assert.Equal(CapabilityBlockReason.ReadOnly, caps.Get(EraseMethod.Overwrite).BlockReason);
        Assert.Equal(CapabilityBlockReason.ReadOnly, caps.Get(EraseMethod.AtaSecurityErase).BlockReason);
    }

    [Fact]
    public void GetCapabilities_OpenFails_FirmwareUnknown_NoThrow()
    {
        var w = new World();
        w.Sessions.QueryError = new Win32IoException("CreateFile", 5);
        var caps = w.Service().GetCapabilities(w.Disk);
        Assert.Equal(MethodAvailability.Unknown, caps.Get(EraseMethod.NvmeSanitizeCryptoErase).Availability);
        Assert.Equal(5, caps.Get(EraseMethod.AtaSecurityErase).ProbeStatus!.Win32Error);
        Assert.Contains(caps.ProbeLog, e => e.Step == "probe.open" && e.Status!.Win32Error == 5);
    }

    [Fact]
    public async Task PlanAsync_IsADryRun_NeedsNoToken_NeverLocksOrWrites()
    {
        var w = new World();
        w.Disk = w.Disk with { IsSsd = true };
        w.Enumerator.Disks[0] = w.Disk;
        var eraser = w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase, (_, m) => FakeEraser.Attempt(m, AttemptOutcome.Succeeded, true),
            MethodAvailability.AvailableUnconfirmed);
        var service = w.Service();

        var plan = await service.PlanAsync(EraseRequest.For(w.Disk));

        Assert.True(plan.IsExecutable);
        Assert.True(plan.Safety.Allowed);
        Assert.Equal([EraseMethod.AtaSecurityErase, EraseMethod.Overwrite], plan.Steps.Select(s => s.Method));
        Assert.Contains(Strings.WarnAtaSecurityErase, plan.Warnings);
        Assert.Contains(Strings.PlanFallbackNotice, plan.Warnings);
        Assert.Empty(eraser.Executed);
        Assert.Empty(w.Sessions.ExclusiveOptions);
        Assert.True(w.DiskUntouched);
        Assert.Equal(ConfirmationPhrase.For(w.Disk), service.GetConfirmationPhrase(w.Disk));
        Assert.Same(w.Environment, service.Environment);
        Assert.Equal([w.Disk], service.GetDisks());

        var overwritePlan = await service.PlanAsync(EraseRequest.For(w.Disk, EraseMethod.Overwrite));
        Assert.Contains(Strings.WarnSsdOverwrite, overwritePlan.Warnings);
    }

    [Fact]
    public async Task PlanAsync_ReportsRefusals_WithoutThrowing()
    {
        var w = new World();
        var service = w.Service();
        w.Enumerator.Disks[0] = w.Disk with { IsSystemDisk = true };
        var plan = await service.PlanAsync(EraseRequest.For(w.Enumerator.Disks[0]));
        Assert.False(plan.IsExecutable);
        Assert.Equal(SafetyViolation.ProtectedDisk, plan.Safety.Violation);
        Assert.Empty(plan.Steps);
        Assert.Empty(w.Sessions.QuerySessions);

        w.Enumerator.Disks.Clear();
        plan = await service.PlanAsync(EraseRequest.For(w.Disk));
        Assert.Equal(SafetyViolation.DiskNotFound, plan.Safety.Violation);
        Assert.Equal(w.Disk.Index, plan.Disk.Index);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.PlanAsync(EraseRequest.For(w.Disk), cts.Token));
        await Assert.ThrowsAsync<ArgumentNullException>(() => service.PlanAsync(null!));
    }

    // ---- misuse ----------------------------------------------------------------------------------------------

    [Fact]
    public async Task SecondConcurrentExecute_Throws_AndServiceIsReusableAfterwards()
    {
        var w = new World();
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        w.Raw.OnWrite = (_, _) => { entered.Set(); release.Wait(TimeSpan.FromSeconds(10)); };
        var service = w.Service();

        var first = service.ExecuteAsync(w.Request(EraseMethod.Overwrite));
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10)));
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.ExecuteAsync(w.Request(EraseMethod.Overwrite)));
        release.Set();
        Assert.True((await first).Success);

        w.Raw.OnWrite = null;
        Assert.True((await service.ExecuteAsync(w.Request(EraseMethod.Overwrite))).Success);
        await Assert.ThrowsAsync<ArgumentNullException>(() => service.ExecuteAsync(null!));
    }

    [Fact]
    public void BrokenProgressSink_DoesNotChangeTheResult()
    {
        var w = new World();
        w.Progress.OnReport = p => { if (p.IsTerminal) throw new InvalidOperationException("ui gone"); };
        Assert.True(w.Run(w.Request(EraseMethod.Overwrite)).Success);
    }

    [Fact]
    public void ProgressSinkThrowingOnEveryReport_OverwriteStillSucceedsAndFinalizes()
    {
        var w = new World();
        w.Progress.OnReport = _ => throw new IOException("stdout gone");
        var result = w.Run(w.Request(EraseMethod.Overwrite));

        Assert.True(result.Success);
        Assert.Equal(EraseMethod.Overwrite, result.MethodUsed);
        Assert.True(w.DiskIsZero);
        Assert.Equal(1, w.Sessions.ExclusiveSessions[0].DeleteLayoutCalls);
    }

    [Fact]
    public void ProgressSinkThrowing_DoesNotTurnAFirmwareStepIntoAnUnknownStateFailure()
    {
        var w = new World();
        // Even an OperationCanceledException from the sink is not a cancellation request.
        w.Progress.OnReport = p => { if (p.Stage == EraseStage.FirmwareErasing) throw new OperationCanceledException("sink"); };
        var eraser = w.AddEraser(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase,
            (_, m) => FakeEraser.Attempt(m, AttemptOutcome.NotAttempted, message: "refused"));
        var result = w.Run();

        Assert.Single(eraser.Executed);
        Assert.Equal(AttemptOutcome.NotAttempted, result.Attempts[0].Outcome);
        Assert.Empty(result.CriticalWarnings);
        Assert.True(result.Success); // the allowed overwrite fallback ran
        Assert.Equal(EraseMethod.Overwrite, result.MethodUsed);
    }

    // ---- end to end with the real engine components over fake hardware -------------------------------------------

    [Fact]
    public void Factory_ComposesRealService_FrozenSataDisk_AutoFallsBackToOverwrite()
    {
        var w = new World();
        var drive = new SimulatedAtaDrive { Frozen = true };
        drive.Identify.Word(217, 0x1C20);
        w.Ata = drive;
        var service = SecureEraseServiceFactory.Create(w.Platform);
        Assert.IsType<SecureEraseService>(service);

        var caps = service.GetCapabilities(w.Disk);
        Assert.Equal(MethodAvailability.Blocked, caps.Get(EraseMethod.AtaSecurityErase).Availability);
        Assert.Equal(CapabilityBlockReason.AtaSecurityFrozen, caps.Get(EraseMethod.AtaSecurityErase).BlockReason);
        Assert.True(caps.AtaSecurity!.Frozen);
        Assert.Equal(CapabilityBlockReason.WrongProtocol, caps.Get(EraseMethod.NvmeSanitizeCryptoErase).BlockReason);

        var result = service.ExecuteAsync(w.Request(), w.Progress).GetAwaiter().GetResult();

        Assert.True(result.Success);
        Assert.Equal(EraseMethod.Overwrite, result.MethodUsed);
        Assert.Equal([EraseMethod.WindowsReinitializeMedia, EraseMethod.Overwrite], result.Attempts.Select(a => a.Method));
        Assert.Equal(AttemptOutcome.NotAttempted, result.Attempts[0].Outcome);
        Assert.Equal(1, result.Attempts[0].Status!.Win32Error);
        Assert.True(w.DiskIsZero);
        Assert.DoesNotContain(drive.Opcodes, o => o is 0xF1 or 0xF3 or 0xF4 or 0xF6); // frozen: no security command ever sent
        AssertTerminalOnceAndLast(w.Progress, EraseStage.Completed);
    }

    [Fact]
    public void RealService_WinPe_AtaSecurityErase_EndToEnd()
    {
        var w = new World();
        w.Environment.IsWindowsPE = true;
        var drive = new SimulatedAtaDrive { OnErase = () => w.Raw.Fill(0) };
        w.Ata = drive;
        var service = new SecureEraseService(w.Platform, new SafetyPolicy(), new EraseMethodPlanner(),
            [new NvmeFirmwareEraser(), new AtaFirmwareEraser { PollInterval = TimeSpan.Zero }, new ReinitializeMediaEraser()], new OverwriteEngine());

        var result = service.ExecuteAsync(w.Request()).GetAwaiter().GetResult();

        Assert.True(result.Success);
        Assert.Equal(EraseMethod.AtaSecurityEraseEnhanced, result.MethodUsed);
        Assert.Equal(SanitizationLevel.Clear, result.SanitizationLevel);
        Assert.Equal(VerificationOutcome.Passed, result.Verification);
        Assert.Equal(0, w.Raw.WriteCalls);
        Assert.False(drive.Enabled);
    }

    [Fact]
    public void RealService_Nvme_SanitizeEndToEnd_AndReinitializeWithoutEvidenceFallsBack()
    {
        var w = new World(BusType.Nvme);
        bool started = false;
        var nvme = new FakeNvme();
        nvme.OnAdmin = c =>
        {
            started = true;
            w.Raw.FillRandom(777); // crypto erase: old data becomes noise
            return new NvmeCommandResult { Win32Error = 0, ReturnStatus = 1 };
        };
        nvme.SanitizeLog = () => started ? NvmeData.SanitizeLog(1, 4) : NvmeData.SanitizeLog(0);
        w.Nvme = nvme;
        var result = SecureEraseServiceFactory.Create(w.Platform).ExecuteAsync(w.Request()).GetAwaiter().GetResult();
        Assert.True(result.Success);
        Assert.Equal(EraseMethod.NvmeSanitizeCryptoErase, result.MethodUsed);
        Assert.Equal(SanitizationLevel.Purge, result.SanitizationLevel);

        // NVMe drive without sanitize/format; REINITIALIZE_MEDIA returns TRUE but changes nothing.
        w = new World(BusType.Nvme);
        w.Nvme = new FakeNvme { Controller = NvmeData.Controller(oacs: 0, sanicap: 0, fna: 0) };
        w.Reinitialize = _ => Win32Result.Success;
        result = SecureEraseServiceFactory.Create(w.Platform).ExecuteAsync(w.Request()).GetAwaiter().GetResult();
        Assert.True(result.Success);
        Assert.Equal(EraseMethod.Overwrite, result.MethodUsed);
        Assert.Equal(AttemptOutcome.Failed, result.Attempts[0].Outcome);
        Assert.Equal(EraseMethod.WindowsReinitializeMedia, result.Attempts[0].Method);

        result = SecureEraseServiceFactory.Create(new World(BusType.Nvme) is var w2 && Setup(w2) ? w2.Platform : null!)
            .ExecuteAsync(w2.Request(fallback: false)).GetAwaiter().GetResult();
        Assert.Equal(EraseOutcome.Failed, result.Outcome);
        Assert.True(w2.Raw.WriteCalls == 0);

        static bool Setup(World world)
        {
            world.Nvme = new FakeNvme { Controller = NvmeData.Controller(oacs: 0, sanicap: 0, fna: 0) };
            world.Reinitialize = _ => Win32Result.Success;
            return true;
        }
    }
}

public class EraseReportWriterTests
{
    private static EraseResult Sample(bool success)
    {
        var disk = TestDisks.Disk(1L << 40, BusType.Nvme) with { Model = "Samsung SSD 980", FirmwareRevision = "1.0" };
        var start = new DateTimeOffset(2026, 5, 1, 10, 0, 0, TimeSpan.Zero);
        return new EraseResult
        {
            Outcome = success ? EraseOutcome.Succeeded : EraseOutcome.Failed,
            Disk = disk,
            RequestedMethod = EraseMethod.Auto,
            MethodUsed = success ? EraseMethod.Overwrite : null,
            StartedAt = start,
            FinishedAt = start.AddMinutes(65),
            Verification = success ? VerificationOutcome.Passed : VerificationOutcome.Failed,
            Trim = TrimOutcome.NotSupported,
            SanitizationLevel = success ? SanitizationLevel.Clear : SanitizationLevel.Unknown,
            DeviceStateChanged = true,
            Message = success ? "완료했습니다" : "실패했습니다",
            CriticalWarnings = success ? [] : ["암호가 남아 있습니다"],
            Attempts =
            [
                new MethodAttempt
                {
                    Method = EraseMethod.NvmeSanitizeCryptoErase, Outcome = AttemptOutcome.NotAttempted, FailureMessage = "거부됨",
                    Status = new DeviceStatus { Win32Error = 317, StorageProtocolStatus = 0 },
                },
                new MethodAttempt
                {
                    Method = EraseMethod.Overwrite, Outcome = success ? AttemptOutcome.Succeeded : AttemptOutcome.Failed,
                    BytesWritten = 1L << 40, PassesCompleted = 1, Verification = VerificationOutcome.Passed, Trim = TrimOutcome.NotSupported,
                    UnwrittenRanges = success ? [] : [new UnwrittenRange(4096, 512, 23)],
                },
            ],
            Log =
            [
                new EraseLogEntry { Timestamp = start, Step = "volume.lock", Message = "잠금", Status = DeviceStatus.FromWin32(0) },
                new EraseLogEntry { Timestamp = start, Step = "overwrite.write.error", Message = "쓰기 오류", Level = EraseLogLevel.Error, Status = DeviceStatus.FromWin32(23) },
            ],
        };
    }

    [Fact]
    public void Json_IsMachineReadable_WithStringEnums_AndReadableKorean()
    {
        string json = new EraseReportWriter().Format(Sample(true), ReportFormat.Json);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal("SecureErase", root.GetProperty("product").GetString());
        Assert.True(root.GetProperty("success").GetBoolean());
        Assert.Equal(0, root.GetProperty("exitCode").GetInt32());
        var result = root.GetProperty("result");
        Assert.Equal("Succeeded", result.GetProperty("outcome").GetString());
        Assert.Equal("Overwrite", result.GetProperty("methodUsed").GetString());
        Assert.Equal("Auto", result.GetProperty("requestedMethod").GetString());
        Assert.Equal("Clear", result.GetProperty("sanitizationLevel").GetString());
        Assert.Equal("SN-ABC12345", result.GetProperty("disk").GetProperty("serialNumber").GetString());
        Assert.Equal(2, result.GetProperty("attempts").GetArrayLength());
        Assert.Equal(317, result.GetProperty("attempts")[0].GetProperty("status").GetProperty("win32Error").GetInt32());
        Assert.Equal("NotAttempted", result.GetProperty("attempts")[0].GetProperty("outcome").GetString());
        Assert.Equal("overwrite.write.error", result.GetProperty("log")[1].GetProperty("step").GetString());
        Assert.Contains("완료했습니다", json); // not \u-escaped

        using var failed = JsonDocument.Parse(new EraseReportWriter().Format(Sample(false), ReportFormat.Json));
        Assert.False(failed.RootElement.GetProperty("success").GetBoolean());
        Assert.Equal(1, failed.RootElement.GetProperty("exitCode").GetInt32());
        Assert.False(failed.RootElement.GetProperty("result").TryGetProperty("methodUsed", out _));
        Assert.Equal(4096, failed.RootElement.GetProperty("result").GetProperty("attempts")[1].GetProperty("unwrittenRanges")[0].GetProperty("offset").GetInt64());
    }

    [Fact]
    public void Text_IsKorean_AndNeverLooksLikeACertificateOnFailure()
    {
        var writer = new EraseReportWriter();
        string ok = writer.Format(Sample(true), ReportFormat.Text);
        Assert.Contains(Strings.ReportTitle, ok);
        Assert.Contains(Strings.OutcomeName(EraseOutcome.Succeeded), ok);
        Assert.Contains("SN-ABC12345", ok);
        Assert.Contains("Samsung SSD 980", ok);
        Assert.Contains("2026-05-01 10:00:00 UTC", ok);
        Assert.Contains("1시간 5분", ok);
        Assert.Contains("Win32=317", ok);
        Assert.Contains("[volume.lock]", ok);
        Assert.DoesNotContain(Strings.ReportNotErasedNotice, ok);

        string failed = writer.Format(Sample(false), ReportFormat.Text);
        Assert.Contains(Strings.ReportNotErasedNotice, failed);
        Assert.Contains(Strings.OutcomeName(EraseOutcome.Failed), failed);
        Assert.Contains("암호가 남아 있습니다", failed);
        Assert.Contains("offset 4096, length 512, Win32 23", failed);

        string missing = writer.Format(Sample(false) with { Disk = null, Attempts = [], Log = [] }, ReportFormat.Text);
        Assert.Contains(Strings.DiskNotFound, missing);
        Assert.Throws<ArgumentOutOfRangeException>(() => writer.Format(Sample(true), (ReportFormat)5));
        Assert.Throws<ArgumentNullException>(() => writer.Format(null!, ReportFormat.Text));
    }

    [Fact]
    public void Write_CreatesUtf8Files()
    {
        string dir = Path.Combine(Path.GetTempPath(), "secure-erase-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var writer = new EraseReportWriter();
            string json = Path.Combine(dir, "report.json");
            string text = Path.Combine(dir, "report.txt");
            writer.Write(Sample(true), ReportFormat.Json, json);
            writer.Write(Sample(true), ReportFormat.Text, text);
            writer.Write(Sample(false), ReportFormat.Text, text); // overwrite

            byte[] jsonBytes = File.ReadAllBytes(json);
            Assert.Equal((byte)'{', jsonBytes[0]); // no BOM
            JsonDocument.Parse(jsonBytes).Dispose();
            byte[] textBytes = File.ReadAllBytes(text);
            Assert.Equal(new byte[] { 0xEF, 0xBB, 0xBF }, textBytes[..3]);
            Assert.Contains(Strings.ReportNotErasedNotice, File.ReadAllText(text));
            Assert.Throws<ArgumentException>(() => writer.Write(Sample(true), ReportFormat.Text, " "));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
