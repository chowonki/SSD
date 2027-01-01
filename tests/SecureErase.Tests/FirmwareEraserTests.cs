using System.Text;
using SecureErase.Core;

namespace SecureErase.Tests;

public class AtaFirmwareEraserTests
{
    private const long Size = 1024 * 1024;
    private static readonly FakeEnvironment FullWindows = new();
    private static readonly FakeEnvironment WinPe = new() { IsWindowsPE = true };

    private static AtaFirmwareEraser Eraser() => new() { PollInterval = TimeSpan.Zero };

    private static FakeSession Session(IAtaPassThrough ata, BusType bus = BusType.Sata, IScsiPassThrough? scsi = null, bool exclusive = true) => new()
    {
        Disk = TestDisks.Disk(Size, bus),
        RawDisk = new FakeRawDisk(Size),
        Ata = ata,
        Scsi = scsi ?? FakeScsi.Unsupported(),
        IsExclusive = exclusive,
    };

    private static SimulatedAtaDrive SanitizeDrive()
    {
        var drive = new SimulatedAtaDrive();
        drive.Identify.Word(59, 0xB000); // sanitize + crypto scramble + block erase
        return drive;
    }

    private static MethodAttempt Execute(SimulatedAtaDrive drive, EraseMethod method, out EraseLog log, ProgressList? progress = null,
        CancellationToken ct = default, TimeSpan? timeout = null, AtaFirmwareEraser? eraser = null)
    {
        log = new EraseLog();
        return (eraser ?? Eraser()).ExecuteAsync(Session(drive), method, timeout, progress, log, ct).GetAwaiter().GetResult();
    }

    private static MethodCapability Cap(IReadOnlyList<MethodCapability> caps, EraseMethod m) => caps.Single(c => c.Method == m);

    // ---- probe -----------------------------------------------------------------------------------------------

    [Fact]
    public void Probe_ReturnsOneCapabilityPerMethod_AndSendsOnlyReadOnlyCommands()
    {
        var drive = SanitizeDrive();
        var caps = Eraser().Probe(Session(drive, exclusive: false), FullWindows, new EraseLog(), out var security);
        Assert.Equal(
            [EraseMethod.AtaSanitizeCryptoScramble, EraseMethod.AtaSanitizeBlockErase, EraseMethod.AtaSecurityEraseEnhanced, EraseMethod.AtaSecurityErase],
            caps.Select(c => c.Method));
        Assert.NotNull(security);
        Assert.All(drive.Commands, c => Assert.True(c.Command == 0xEC || (c.Command == 0xB4 && c.Features == 0)));
        Assert.False(drive.Enabled);
    }

    [Fact]
    public void Probe_FullWindows_IsUnconfirmed_WinPe_IsAvailable()
    {
        var full = Eraser().Probe(Session(SanitizeDrive()), FullWindows, new EraseLog());
        Assert.All(full, c =>
        {
            Assert.Equal(MethodAvailability.AvailableUnconfirmed, c.Availability);
            Assert.Equal(CapabilityBlockReason.RestrictedByOperatingSystem, c.BlockReason);
            Assert.NotEqual("", c.BlockReasonText);
            Assert.True(c.IsSelectable);
        });
        var pe = Eraser().Probe(Session(SanitizeDrive()), WinPe, new EraseLog());
        Assert.All(pe, c => Assert.Equal(MethodAvailability.Available, c.Availability));
        Assert.Equal(SanitizationLevel.Purge, Cap(pe, EraseMethod.AtaSanitizeBlockErase).SanitizationLevel);
        Assert.Equal(SanitizationLevel.Clear, Cap(pe, EraseMethod.AtaSecurityErase).SanitizationLevel);
    }

    [Fact]
    public void Probe_SecurityStates_Block()
    {
        void Check(Action<SimulatedAtaDrive> setup, CapabilityBlockReason reason, FreezeState freeze)
        {
            var drive = new SimulatedAtaDrive();
            setup(drive);
            var caps = Eraser().Probe(Session(drive), WinPe, new EraseLog(), out var security);
            foreach (var m in new[] { EraseMethod.AtaSecurityEraseEnhanced, EraseMethod.AtaSecurityErase })
            {
                var c = Cap(caps, m);
                Assert.Equal(MethodAvailability.Blocked, c.Availability);
                Assert.Equal(reason, c.BlockReason);
                Assert.Equal(freeze, c.FreezeState);
                Assert.False(c.IsSelectable);
            }
            Assert.NotNull(security);
        }
        Check(d => d.Frozen = true, CapabilityBlockReason.AtaSecurityFrozen, FreezeState.Frozen);
        Check(d => d.Locked = true, CapabilityBlockReason.AtaSecurityLocked, FreezeState.NotFrozen);
        Check(d => d.Enabled = true, CapabilityBlockReason.AtaSecurityEnabled, FreezeState.NotFrozen);
        Check(d => d.CountExpired = true, CapabilityBlockReason.AtaSecurityCountExpired, FreezeState.NotFrozen);
    }

    [Fact]
    public void Probe_UnsupportedFeatures()
    {
        var noSecurity = new SimulatedAtaDrive { SecuritySupported = false, EnhancedSupported = false };
        var caps = Eraser().Probe(Session(noSecurity), WinPe, new EraseLog());
        Assert.All(caps, c => Assert.Equal(MethodAvailability.NotSupported, c.Availability));
        Assert.All(caps, c => Assert.Equal(CapabilityBlockReason.NotSupportedByDevice, c.BlockReason));
        Assert.Single(noSecurity.Commands); // no sanitize status query when sanitize is not supported

        var noEnhanced = new SimulatedAtaDrive { EnhancedSupported = false };
        noEnhanced.Identify.Word(59, 0x3000).Word(89, 30); // sanitize + crypto only
        caps = Eraser().Probe(Session(noEnhanced), WinPe, new EraseLog());
        Assert.Equal(MethodAvailability.NotSupported, Cap(caps, EraseMethod.AtaSecurityEraseEnhanced).Availability);
        Assert.Equal(MethodAvailability.Available, Cap(caps, EraseMethod.AtaSecurityErase).Availability);
        Assert.Equal(TimeSpan.FromMinutes(60), Cap(caps, EraseMethod.AtaSecurityErase).EstimatedDuration);
        Assert.Equal(MethodAvailability.Available, Cap(caps, EraseMethod.AtaSanitizeCryptoScramble).Availability);
        Assert.Equal(MethodAvailability.NotSupported, Cap(caps, EraseMethod.AtaSanitizeBlockErase).Availability);

        // Word 59 bit 12 (feature set) is required even when a subcommand bit is set.
        var noFeatureSet = new SimulatedAtaDrive();
        noFeatureSet.Identify.Word(59, 0xA000);
        caps = Eraser().Probe(Session(noFeatureSet), WinPe, new EraseLog());
        Assert.Equal(MethodAvailability.NotSupported, Cap(caps, EraseMethod.AtaSanitizeCryptoScramble).Availability);
    }

    [Fact]
    public void Probe_SanitizeStates()
    {
        var frozen = SanitizeDrive();
        frozen.SanitizeFrozen = true;
        var caps = Eraser().Probe(Session(frozen), WinPe, new EraseLog());
        Assert.Equal(CapabilityBlockReason.AtaSanitizeFrozen, Cap(caps, EraseMethod.AtaSanitizeCryptoScramble).BlockReason);
        Assert.Equal(FreezeState.Frozen, Cap(caps, EraseMethod.AtaSanitizeBlockErase).FreezeState);
        Assert.Equal(MethodAvailability.Available, Cap(caps, EraseMethod.AtaSecurityErase).Availability);

        var busy = SanitizeDrive();
        busy.Override = c => c.Command == 0xB4 ? SimulatedAtaDrive.Ok(0x4000, 0x100, high: true) : null;
        caps = Eraser().Probe(Session(busy), WinPe, new EraseLog());
        Assert.Equal(CapabilityBlockReason.SanitizeInProgress, Cap(caps, EraseMethod.AtaSanitizeBlockErase).BlockReason);
        Assert.Equal(MethodAvailability.Blocked, Cap(caps, EraseMethod.AtaSanitizeBlockErase).Availability);

        var locked = SanitizeDrive();
        locked.Locked = true;
        caps = Eraser().Probe(Session(locked), WinPe, new EraseLog());
        Assert.Equal(CapabilityBlockReason.AtaSecurityLocked, Cap(caps, EraseMethod.AtaSanitizeCryptoScramble).BlockReason);
        Assert.DoesNotContain(locked.Commands, c => c.Command == 0xB4);

        // The OS refuses even the status query: completion could never be confirmed → not selectable.
        var refused = SanitizeDrive();
        refused.Override = c => c.Command == 0xB4 ? new AtaCommandResult { Win32Error = 50 } : null;
        caps = Eraser().Probe(Session(refused), FullWindows, new EraseLog());
        var cap = Cap(caps, EraseMethod.AtaSanitizeCryptoScramble);
        Assert.False(cap.IsSelectable);
        Assert.Equal(50, cap.ProbeStatus!.Win32Error);

        // Status bits not returned (no high-order bytes) → not selectable.
        var blind = SanitizeDrive();
        blind.Override = c => c.Command == 0xB4 ? SimulatedAtaDrive.Ok(0, 0, high: false) : null;
        caps = Eraser().Probe(Session(blind), WinPe, new EraseLog());
        Assert.False(Cap(caps, EraseMethod.AtaSanitizeCryptoScramble).IsSelectable);

        // Failure state: a new sanitize is the recovery, so it stays selectable and is explained.
        var failed = SanitizeDrive();
        failed.SanitizeFailureState = true;
        caps = Eraser().Probe(Session(failed), WinPe, new EraseLog());
        Assert.True(Cap(caps, EraseMethod.AtaSanitizeBlockErase).IsSelectable);
        Assert.Equal(CapabilityBlockReason.PreviousSanitizeFailed, Cap(caps, EraseMethod.AtaSanitizeBlockErase).BlockReason);
    }

    [Theory]
    [InlineData(BusType.Nvme)]
    [InlineData(BusType.Sd)]
    [InlineData(BusType.Virtual)]
    [InlineData(BusType.StorageSpaces)]
    public void Probe_WrongBus_SendsNothing(BusType bus)
    {
        var drive = new SimulatedAtaDrive();
        var caps = Eraser().Probe(Session(drive, bus), WinPe, new EraseLog(), out var security);
        Assert.Equal(4, caps.Count);
        Assert.All(caps, c => Assert.Equal(CapabilityBlockReason.WrongProtocol, c.BlockReason));
        Assert.All(caps, c => Assert.Equal(MethodAvailability.NotSupported, c.Availability));
        Assert.Empty(drive.Commands);
        Assert.Null(security);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(50)]
    public void Probe_FallsBackToSat_WhenAtaPassThroughIsNotImplemented(int win32)
    {
        var drive = SanitizeDrive();
        // The bridge: SAT CDB in, simulated drive behind. IDENTIFY only for this test.
        var scsi = new FakeScsi(c =>
        {
            Assert.Equal(0x85, c.Cdb[0]);
            return c.Cdb[14] == 0xEC
                ? new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0, DataIn = drive.IdentifyData() }
                : new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0 };
        });
        var direct = FakeAta.Unsupported(win32);
        var log = new EraseLog();
        var caps = Eraser().Probe(Session(direct, BusType.Usb, scsi), WinPe, log, out var security);

        Assert.Single(direct.Commands);
        Assert.NotNull(security);
        Assert.Equal(MethodAvailability.Available, Cap(caps, EraseMethod.AtaSecurityErase).Availability);
        // Sanitize status came back without registers through this bridge → cannot be confirmed → not selectable.
        Assert.False(Cap(caps, EraseMethod.AtaSanitizeCryptoScramble).IsSelectable);
        Assert.Contains(log.Entries, e => e.Step == "ata.identify.sat");
    }

    [Fact]
    public void Probe_NoPassThroughAtAll_IsPassThroughUnavailable()
    {
        var caps = Eraser().Probe(Session(FakeAta.Unsupported(1), BusType.Usb, FakeScsi.Unsupported(1)), WinPe, new EraseLog(), out var security);
        Assert.All(caps, c =>
        {
            Assert.Equal(MethodAvailability.NotSupported, c.Availability);
            Assert.Equal(CapabilityBlockReason.PassThroughUnavailable, c.BlockReason);
            Assert.Equal(1, c.ProbeStatus!.Win32Error);
        });
        Assert.Null(security);
    }

    [Fact]
    public void Probe_IdentifyError_IsUnknown_NotSupportedOrAvailable()
    {
        var scsi = FakeScsi.Unsupported();
        var caps = Eraser().Probe(Session(FakeAta.Unsupported(1117), BusType.Sata, scsi), WinPe, new EraseLog());
        Assert.All(caps, c =>
        {
            Assert.Equal(MethodAvailability.Unknown, c.Availability);
            Assert.Equal(CapabilityBlockReason.ProbeFailed, c.BlockReason);
            Assert.Equal(1117, c.ProbeStatus!.Win32Error);
        });
        Assert.Empty(scsi.Commands); // SAT fallback only for "not implemented" codes

        // IDENTIFY answered by an ATAPI device, with ERR, with all zeros or short data is not usable either.
        foreach (var bad in new Func<AtaCommand, AtaCommandResult>[]
        {
            _ => SimulatedAtaDrive.Abort(),
            _ => SimulatedAtaDrive.Ok(data: new byte[512]),
            _ => SimulatedAtaDrive.Ok(data: new byte[256]),
            _ => SimulatedAtaDrive.Ok(data: new AtaIdentifyBuilder().Word(0, 0x8000).Word(128, 0x21).Build()),
            _ => throw new InvalidOperationException("transport bug"),
        })
        {
            caps = Eraser().Probe(Session(new FakeAta(bad)), WinPe, new EraseLog());
            Assert.All(caps, c => Assert.False(c.IsSelectable));
        }
    }

    // ---- security erase --------------------------------------------------------------------------------------

    [Theory]
    [InlineData(EraseMethod.AtaSecurityErase, false)]
    [InlineData(EraseMethod.AtaSecurityEraseEnhanced, true)]
    public void SecurityErase_Succeeds_WithExactCommandSequence(EraseMethod method, bool enhanced)
    {
        var drive = new SimulatedAtaDrive();
        var progress = new ProgressList();
        var attempt = Execute(drive, method, out var log, progress);

        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.True(attempt.DeviceStateChanged);
        Assert.False(attempt.BlocksFallback);
        Assert.Equal(new byte[] { 0xEC, 0xF1, 0xEC, 0xF3, 0xF4, 0xEC }, drive.Opcodes);
        Assert.Equal(1, drive.Erased);
        Assert.Equal(enhanced, drive.LastEraseEnhanced);
        Assert.False(drive.Enabled);

        // Password block: User identifier, High capability, Microsoft's WinPE password zero padded to 32 bytes.
        var set = drive.Commands[1];
        Assert.Equal(512, set.DataOut!.Length);
        Assert.Equal(0, set.DataOut[0]);
        Assert.Equal(0, set.DataOut[1]);
        var expected = new byte[32];
        Encoding.ASCII.GetBytes("AutoATAWindowsString12345678901", expected);
        Assert.Equal(expected, set.DataOut.AsSpan(2, 32).ToArray());
        Assert.Equal(-1, set.DataOut.AsSpan(34).IndexOfAnyExcept((byte)0));
        Assert.Equal(DataDirection.Out, set.Direction);
        Assert.Equal(1, set.Count);
        Assert.False(set.Is48Bit);

        var erase = drive.Commands[4];
        Assert.Equal(enhanced ? 0x02 : 0x00, erase.DataOut![0]);
        Assert.Equal(expected, erase.DataOut.AsSpan(2, 32).ToArray());
        Assert.True(erase.TimeoutSeconds >= 7200);
        Assert.Equal(DataDirection.None, drive.Commands[3].Direction);

        var p = Assert.Single(progress.Items);
        Assert.Equal(EraseStage.FirmwareErasing, p.Stage);
        Assert.Null(p.Percent); // blocking command: indeterminate
        Assert.Contains(log.Entries, e => e.Step == "ata.security.erase-unit" && e.Status!.AtaStatus == 0x50);
    }

    [Fact]
    public void SecurityErase_UsesDeviceEstimateAndRequestTimeout()
    {
        Assert.Equal(TimeSpan.FromHours(2), AtaFirmwareEraser.EraseUnitTimeout(null, false, 0));
        Assert.Equal(TimeSpan.FromMinutes(100 + 100 + 30), AtaFirmwareEraser.EraseUnitTimeout(TimeSpan.FromMinutes(100), false, 1L << 44));
        Assert.Equal(TimeSpan.FromHours(2), AtaFirmwareEraser.EraseUnitTimeout(TimeSpan.FromMinutes(2), false, 1L << 44));
        // Saturated or missing estimate: at least the time to write the disk at 30 MB/s.
        long sixteenTb = 16L * 1000 * 1000 * 1000 * 1000;
        Assert.True(AtaFirmwareEraser.EraseUnitTimeout(TimeSpan.FromMinutes(510), true, sixteenTb) > TimeSpan.FromHours(100));
        Assert.True(AtaFirmwareEraser.EraseUnitTimeout(null, false, sixteenTb) > TimeSpan.FromHours(100));

        var drive = new SimulatedAtaDrive();
        Execute(drive, EraseMethod.AtaSecurityErase, out _, timeout: TimeSpan.FromMinutes(7));
        Assert.Equal(420, drive.Commands.Single(c => c.Command == 0xF4).TimeoutSeconds);
    }

    [Fact]
    public void SecurityErase_NeverSendsStateChangingCommands_WhenPreconditionsFail()
    {
        foreach (var setup in new Action<SimulatedAtaDrive>[]
        {
            d => d.Frozen = true, d => d.Locked = true, d => d.Enabled = true, d => d.CountExpired = true, d => d.SecuritySupported = false,
        })
        {
            var drive = new SimulatedAtaDrive();
            setup(drive);
            var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);
            Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
            Assert.False(attempt.DeviceStateChanged);
            Assert.False(attempt.BlocksFallback);
            Assert.NotEqual("", attempt.FailureMessage);
            Assert.Equal(new byte[] { 0xEC }, drive.Opcodes);
        }

        var noEnhanced = new SimulatedAtaDrive { EnhancedSupported = false };
        Assert.Equal(AttemptOutcome.NotAttempted, Execute(noEnhanced, EraseMethod.AtaSecurityEraseEnhanced, out _).Outcome);
        Assert.Equal(new byte[] { 0xEC }, noEnhanced.Opcodes);
    }

    [Theory]
    [InlineData(50)]
    [InlineData(5)]
    [InlineData(1)]
    public void SecurityErase_SetPasswordRefusedByWindows_IsNotAttempted(int win32)
    {
        var drive = new SimulatedAtaDrive();
        drive.Override = c => c.Command == 0xF1 ? new AtaCommandResult { Win32Error = win32 } : null;
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);
        Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
        Assert.Equal(win32, attempt.Status!.Win32Error);
        Assert.False(attempt.DeviceStateChanged);
        Assert.Equal(new byte[] { 0xEC, 0xF1, 0xEC }, drive.Opcodes); // verified by IDENTIFY, no PREPARE / ERASE
    }

    [Fact]
    public void SecurityErase_SetPasswordReportedFailed_ButPasswordIsSet_IsRolledBack()
    {
        // The IOCTL claims failure, yet the drive took the password: trust the drive, clean up.
        var drive = new SimulatedAtaDrive();
        drive.Override = c =>
        {
            if (c.Command != 0xF1) return null;
            drive.Override = null;
            drive.Execute(c);
            drive.Commands.RemoveAt(drive.Commands.Count - 1);
            drive.EraseUnitFails = true;
            return new AtaCommandResult { Win32Error = 1117 };
        };
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.False(drive.Enabled);
        Assert.Contains((byte)0xF6, drive.Opcodes);
        Assert.False(attempt.BlocksFallback);
    }

    [Fact]
    public void SecurityErase_EraseUnitAborted_RemovesPassword_AndAllowsFallback()
    {
        var drive = new SimulatedAtaDrive { EraseUnitFails = true };
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out var log);

        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(new byte[] { 0xEC, 0xF1, 0xEC, 0xF3, 0xF4, 0xEC, 0xF6, 0xEC }, drive.Opcodes);
        Assert.False(drive.Enabled);
        Assert.False(attempt.BlocksFallback);
        Assert.False(attempt.DeviceStateChanged); // aborted by the device, password removed again
        Assert.Empty(attempt.CriticalWarnings);
        Assert.Equal((byte?)0x51, attempt.Status!.AtaStatus);
        Assert.Equal((byte?)0x04, attempt.Status.AtaError);
        Assert.Equal(0, drive.Erased);
        Assert.Contains(log.Entries, e => e.Step == "ata.security.rollback" && e.Level == EraseLogLevel.Info);
    }

    [Fact]
    public void SecurityErase_PasswordCannotBeRemoved_BlocksFallback_AndTellsThePassword()
    {
        var drive = new SimulatedAtaDrive { EraseUnitFails = true, DisableFails = true };
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);

        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(drive.Enabled);
        Assert.True(attempt.BlocksFallback);
        Assert.True(attempt.DeviceStateChanged);
        var warning = Assert.Single(attempt.CriticalWarnings);
        Assert.Contains("AutoATAWindowsString12345678901", warning);
    }

    [Fact]
    public void SecurityErase_PrepareRejected_RollsBack_WithoutSendingEraseUnit()
    {
        var drive = new SimulatedAtaDrive();
        drive.Override = c => c.Command == 0xF3 ? SimulatedAtaDrive.Abort() : null;
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.DoesNotContain((byte)0xF4, drive.Opcodes);
        Assert.Contains((byte)0xF6, drive.Opcodes);
        Assert.False(drive.Enabled);
        Assert.False(attempt.BlocksFallback);
        Assert.False(attempt.DeviceStateChanged);
    }

    [Fact]
    public void SecurityErase_EraseUnitWithoutCleanStatus_IsNotSuccess_EvenIfSecurityIsDisabled()
    {
        // e.g. the transport timed out although the drive finished: cannot be attributed → not success.
        var drive = new SimulatedAtaDrive();
        drive.Override = c =>
        {
            if (c.Command != 0xF4) return null;
            drive.Enabled = false;
            return new AtaCommandResult { Win32Error = 121 };
        };
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.DeviceStateChanged);
        Assert.False(attempt.BlocksFallback);
        Assert.Equal(121, attempt.Status!.Win32Error);
    }

    [Fact]
    public void SecurityErase_EraseUnitCleanStatus_ButSecurityStillEnabled_IsFailure()
    {
        var drive = new SimulatedAtaDrive();
        drive.Override = c => c.Command == 0xF4 ? SimulatedAtaDrive.Ok() : null; // lies: nothing erased, still enabled
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(0, drive.Erased);
        Assert.True(attempt.DeviceStateChanged);
    }

    [Fact]
    public void SecurityErase_StateUnreadableAfterErase_BlocksFallback()
    {
        var drive = new SimulatedAtaDrive();
        bool erased = false;
        drive.Override = c =>
        {
            if (c.Command == 0xF4) { erased = true; return new AtaCommandResult { Win32Error = 55 }; }
            return erased && c.Command == 0xEC ? new AtaCommandResult { Win32Error = 55 } : null;
        };
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        Assert.Single(attempt.CriticalWarnings);
        Assert.Equal(5, drive.Opcodes.Skip(5).Count(o => o == 0xEC)); // retried
    }

    [Fact]
    public void SecurityErase_DriveComesBackLocked_IsUnlockedOnce_ThenPasswordRemoved()
    {
        // The erase is interrupted by a reset / power cycle: the drive reports enabled + locked afterwards.
        var drive = new SimulatedAtaDrive();
        drive.Override = c =>
        {
            if (c.Command != 0xF4) return null;
            drive.Locked = true;
            return new AtaCommandResult { Win32Error = 121 };
        };
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);

        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(new byte[] { 0xEC, 0xF1, 0xEC, 0xF3, 0xF4, 0xEC, 0xF2, 0xF6, 0xEC }, drive.Opcodes);
        Assert.False(drive.Enabled);
        Assert.False(drive.Locked);
        Assert.False(attempt.BlocksFallback);
        Assert.True(attempt.DeviceStateChanged); // a timed-out erase may have changed data
        Assert.Empty(attempt.CriticalWarnings);
        var unlock = drive.Commands[6];
        Assert.Equal(0, unlock.DataOut![0]); // User password
        Assert.Equal(30, unlock.TimeoutSeconds);
    }

    [Theory]
    [InlineData("unlock-fails")]
    [InlineData("frozen")]
    [InlineData("count-expired")]
    public void SecurityErase_LockedDrive_ThatCannotBeUnlocked_BlocksFallback_AndNeverRetriesUnlock(string why)
    {
        var drive = new SimulatedAtaDrive { UnlockFails = why == "unlock-fails" };
        drive.Override = c =>
        {
            if (c.Command != 0xF4) return null;
            drive.Locked = true;
            drive.Frozen = why == "frozen";
            drive.CountExpired = why == "count-expired";
            return new AtaCommandResult { Win32Error = 121 };
        };
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);

        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        Assert.True(drive.Locked);
        Assert.Contains("AutoATAWindowsString12345678901", Assert.Single(attempt.CriticalWarnings));
        // Every failed unlock costs one of five attempts: at most one, and none when it cannot work.
        Assert.Equal(why == "unlock-fails" ? 1 : 0, drive.UnlockAttempts);
        Assert.Equal(1, drive.Opcodes.Count(o => o == 0xF4)); // the erase is never re-issued automatically
    }

    [Fact]
    public void SecurityErase_EstimateBeyondPassThroughLimit_IsNotAttempted_BeforeAnyStateChange()
    {
        var drive = new SimulatedAtaDrive();
        drive.Identify.Word(89, 0x8000 | 1000); // 2000 minutes > 30 hours
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);

        Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
        Assert.False(attempt.DeviceStateChanged);
        Assert.Equal(new byte[] { 0xEC }, drive.Opcodes);
        Assert.False(drive.Enabled);
    }

    [Fact]
    public void SecurityErase_TimeoutIsClampedToThePassThroughLimit()
    {
        Assert.Equal(108000, PassThroughLimits.MaxTimeoutSeconds);
        Assert.Equal(108000, PassThroughLimits.ClampTimeout(int.MaxValue / 2));
        Assert.Equal(30, PassThroughLimits.ClampTimeout(30));

        // A user-supplied timeout above the limit, and a padded estimate above it (1000 min * 2 + 30 min).
        var drive = new SimulatedAtaDrive();
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out var log, timeout: TimeSpan.FromHours(100));
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(108000, drive.Commands.Single(c => c.Command == 0xF4).TimeoutSeconds);
        Assert.Contains(log.Entries, e => e.Step == "ata.security.timeout");

        drive = new SimulatedAtaDrive();
        drive.Identify.Word(89, 0x8000 | 500);
        Assert.Equal(AttemptOutcome.Succeeded, Execute(drive, EraseMethod.AtaSecurityErase, out _).Outcome);
        Assert.Equal(108000, drive.Commands.Single(c => c.Command == 0xF4).TimeoutSeconds);
    }

    [Fact]
    public void SecurityErase_NonDeviceExceptionAfterPasswordSet_RollsThePasswordBack()
    {
        // The timer used between post-erase IDENTIFY retries throws while the drive still carries the password.
        var drive = new SimulatedAtaDrive { EraseUnitFails = true };
        int identifies = 0;
        drive.Override = c =>
        {
            if (c.Command != 0xEC) return null;
            identifies++;
            return identifies == 3 ? new AtaCommandResult { Win32Error = 1117 } : null; // first post-erase IDENTIFY fails
        };
        var eraser = new AtaFirmwareEraser(new ThrowingDelayTimeProvider()) { PollInterval = TimeSpan.FromSeconds(1) };
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _, eraser: eraser);

        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Contains((byte)0xF6, drive.Opcodes);
        Assert.False(drive.Enabled); // password removed instead of being left behind silently
        Assert.False(attempt.BlocksFallback);
        Assert.Empty(attempt.CriticalWarnings);

        // Same, but the password cannot be removed: the user must be told the password.
        drive = new SimulatedAtaDrive { EraseUnitFails = true, DisableFails = true };
        identifies = 0;
        var d2 = drive;
        drive.Override = c => c.Command == 0xEC && ++identifies == 3 ? new AtaCommandResult { Win32Error = 1117 } : null;
        attempt = Execute(d2, EraseMethod.AtaSecurityErase, out _, eraser: new AtaFirmwareEraser(new ThrowingDelayTimeProvider()) { PollInterval = TimeSpan.FromSeconds(1) });
        Assert.True(attempt.BlocksFallback);
        Assert.Contains("AutoATAWindowsString12345678901", Assert.Single(attempt.CriticalWarnings));
    }

    private sealed class ThrowingDelayTimeProvider : TimeProvider
    {
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
            throw new InvalidOperationException("timer broke");
    }

    [Fact]
    public void SecurityErase_StateUnreadableAfterSetPassword_BlocksFallback()
    {
        var drive = new SimulatedAtaDrive();
        bool set = false;
        drive.Override = c =>
        {
            if (c.Command == 0xF1) set = true;
            return set && c.Command == 0xEC ? new AtaCommandResult { Win32Error = 1117 } : null;
        };
        var attempt = Execute(drive, EraseMethod.AtaSecurityErase, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        Assert.Contains((byte)0xF6, drive.Opcodes);
        Assert.DoesNotContain((byte)0xF4, drive.Opcodes);
    }

    [Fact]
    public void Execute_CanceledBeforeStart_SendsNothing()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        foreach (var method in new[] { EraseMethod.AtaSecurityErase, EraseMethod.AtaSanitizeBlockErase })
        {
            var drive = SanitizeDrive();
            var attempt = Execute(drive, method, out _, ct: cts.Token);
            Assert.Equal(AttemptOutcome.Canceled, attempt.Outcome);
            Assert.False(attempt.DeviceStateChanged);
            Assert.Empty(drive.Commands);
        }
    }

    [Fact]
    public async Task Execute_RejectsWrongFamilyAndNonExclusiveSession()
    {
        var eraser = Eraser();
        await Assert.ThrowsAsync<ArgumentException>(() => eraser.ExecuteAsync(Session(new SimulatedAtaDrive()), EraseMethod.Overwrite, null, null, new EraseLog(), default));
        await Assert.ThrowsAsync<ArgumentException>(() => eraser.ExecuteAsync(Session(new SimulatedAtaDrive(), exclusive: false), EraseMethod.AtaSecurityErase, null, null, new EraseLog(), default));
        Assert.Equal(EraseMethodFamily.Ata, eraser.Family);
    }

    // ---- sanitize --------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(EraseMethod.AtaSanitizeCryptoScramble, 0x0011, 0x43727970UL)]
    [InlineData(EraseMethod.AtaSanitizeBlockErase, 0x0012, 0x426B4572UL)]
    public void Sanitize_Succeeds_AfterPollingUntilDeviceConfirms(EraseMethod method, int feature, ulong signature)
    {
        var drive = SanitizeDrive();
        drive.SanitizePollsInProgress = 3;
        var progress = new ProgressList();
        using var cts = new CancellationTokenSource();
        progress.OnReport = _ => cts.Cancel(); // cancellation after the start must be ignored
        var attempt = Execute(drive, method, out var log, progress, cts.Token);

        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(1, drive.Erased);
        var start = drive.Commands.Single(c => c.Command == 0xB4 && c.Features != 0);
        Assert.Equal(feature, start.Features);
        Assert.Equal(signature, start.Lba);
        Assert.Equal(0, start.Count); // FAILURE MODE = 0
        Assert.True(start.Is48Bit);
        Assert.Equal(DataDirection.None, start.Direction);
        Assert.Equal(1 + 4, drive.Commands.Count(c => c.Command == 0xB4 && c.Features == 0)); // pre-check + 3 in progress + final
        Assert.Contains(progress.Items, p => p.Percent == 50.0);
        Assert.DoesNotContain(drive.Opcodes, o => o is 0xF1 or 0xF4);
        Assert.Contains(log.Entries, e => e.Step == "ata.sanitize.start");
    }

    [Fact]
    public void Sanitize_DeviceDoesNotConfirmCompletion_IsFailure_AndBlocksFallback()
    {
        var drive = SanitizeDrive();
        drive.SanitizeWillSucceed = false;
        var attempt = Execute(drive, EraseMethod.AtaSanitizeBlockErase, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        Assert.True(attempt.DeviceStateChanged);
        Assert.Single(attempt.CriticalWarnings);
        Assert.Equal(0, drive.Erased);
    }

    [Fact]
    public void Sanitize_FinishedWithoutCompletedBit_IsFailure()
    {
        var drive = SanitizeDrive();
        int status = 0;
        drive.Override = c => c.Command == 0xB4 && c.Features == 0 && status++ > 0 ? SimulatedAtaDrive.Ok(0x0000, 0xFFFF, high: true) : null;
        var attempt = Execute(drive, EraseMethod.AtaSanitizeBlockErase, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
    }

    [Fact]
    public void Sanitize_StaleCompletedBit_IsNotSuccess_WhenStartWasRefused()
    {
        // A previous sanitize left "completed without error" set; our start command is refused by Windows.
        var drive = SanitizeDrive();
        drive.SanitizeCompletedBit = true;
        drive.Override = c => c.Command == 0xB4 && c.Features != 0 ? new AtaCommandResult { Win32Error = 50 } : null;
        var attempt = Execute(drive, EraseMethod.AtaSanitizeCryptoScramble, out _);
        Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
        Assert.Equal(50, attempt.Status!.Win32Error);
        Assert.False(attempt.DeviceStateChanged);
        Assert.Equal(0, drive.Erased);
    }

    [Fact]
    public void Sanitize_StartAbortedByDevice_IsNotAttempted()
    {
        var drive = SanitizeDrive();
        drive.Override = c => c.Command == 0xB4 && c.Features != 0 ? SimulatedAtaDrive.Abort(2) : null;
        var attempt = Execute(drive, EraseMethod.AtaSanitizeCryptoScramble, out _);
        Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
        Assert.Equal((byte?)0x04, attempt.Status!.AtaError);
    }

    [Fact]
    public void Sanitize_StartTimesOut_ButDeviceReportsInProgress_IsFollowedToTheEnd()
    {
        var drive = SanitizeDrive();
        drive.Override = c =>
        {
            if (c.Command != 0xB4 || c.Features == 0) return null;
            drive.Override = null;
            drive.Execute(c);
            drive.Commands.RemoveAt(drive.Commands.Count - 1);
            return new AtaCommandResult { Win32Error = 121 };
        };
        var attempt = Execute(drive, EraseMethod.AtaSanitizeCryptoScramble, out _);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(1, drive.Erased);
    }

    [Fact]
    public void Sanitize_AmbiguousStart_NotInProgress_IsFailedNotSuccessNorUntouched()
    {
        var drive = SanitizeDrive();
        drive.SanitizeCompletedBit = true;
        drive.Override = c => c.Command == 0xB4 && c.Features != 0 ? new AtaCommandResult { Win32Error = 121 } : null;
        var attempt = Execute(drive, EraseMethod.AtaSanitizeCryptoScramble, out _);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.DeviceStateChanged);
        Assert.False(attempt.BlocksFallback);
    }

    [Fact]
    public void Sanitize_PreconditionsFail_NothingStarted()
    {
        void Check(Action<SimulatedAtaDrive> setup)
        {
            var drive = SanitizeDrive();
            setup(drive);
            var attempt = Execute(drive, EraseMethod.AtaSanitizeBlockErase, out _);
            Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
            Assert.DoesNotContain(drive.Commands, c => c.Command == 0xB4 && c.Features != 0);
            Assert.Equal(0, drive.Erased);
        }
        Check(d => d.SanitizeFrozen = true);
        Check(d => d.Locked = true);
        Check(d => d.Identify.Word(59, 0x3000));   // block erase not supported
        Check(d => d.Identify.Word(59, 0));
        Check(d => d.Override = c => c.Command == 0xB4 && c.Features == 0 ? SimulatedAtaDrive.Ok(0x4000, 0, high: true) : null);   // already running
        Check(d => d.Override = c => c.Command == 0xB4 && c.Features == 0 ? SimulatedAtaDrive.Ok(0, 0, high: false) : null);       // status unreadable
        Check(d => d.Override = c => c.Command == 0xB4 && c.Features == 0 ? new AtaCommandResult { Win32Error = 50 } : null);
        Check(d => d.Override = c => c.Command == 0xEC ? new AtaCommandResult { Win32Error = 1117 } : null);
    }

    [Fact]
    public void Sanitize_FromFailureState_CanBeRetried()
    {
        var drive = SanitizeDrive();
        drive.SanitizeFailureState = true;
        var attempt = Execute(drive, EraseMethod.AtaSanitizeBlockErase, out _);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
    }

    [Fact]
    public void Sanitize_Timeout_IsFailure_BlocksFallback_AndWarnsThatItMayStillRun()
    {
        var drive = SanitizeDrive();
        drive.SanitizePollsInProgress = int.MaxValue;
        var attempt = Execute(drive, EraseMethod.AtaSanitizeBlockErase, out _, timeout: TimeSpan.FromMilliseconds(30));
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        Assert.True(attempt.DeviceStateChanged);
        Assert.Single(attempt.CriticalWarnings);
    }

    [Fact]
    public void Sanitize_StatusLostWhilePolling_IsFailure()
    {
        var drive = SanitizeDrive();
        int status = 0;
        drive.Override = c => c.Command == 0xB4 && c.Features == 0 && status++ > 0 ? new AtaCommandResult { Win32Error = 1117 } : null;
        var eraser = new AtaFirmwareEraser { PollInterval = TimeSpan.Zero, MaxConsecutivePollFailures = 3 };
        var attempt = Execute(drive, EraseMethod.AtaSanitizeBlockErase, out _, eraser: eraser);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        Assert.Equal(1117, attempt.Status!.Win32Error);
    }
}

public class NvmeFirmwareEraserTests
{
    private const long Size = 1024 * 1024;
    private static readonly FakeEnvironment Win11 = new();
    private static readonly FakeEnvironment Win10 = new() { OSVersion = new Version(10, 0, 19045) };
    private static readonly FakeEnvironment WinPe = new() { IsWindowsPE = true, OSVersion = new Version(10, 0, 19045) };

    private static NvmeFirmwareEraser Eraser() => new() { PollInterval = TimeSpan.Zero };

    private static FakeSession Session(FakeNvme? nvme, IScsiPassThrough? scsi = null, BusType bus = BusType.Nvme) => new()
    {
        Disk = TestDisks.Disk(Size, bus),
        RawDisk = new FakeRawDisk(Size),
        Nvme = nvme,
        Scsi = scsi ?? FakeScsi.Unsupported(),
    };

    private static MethodAttempt Execute(FakeNvme nvme, EraseMethod method, IScsiPassThrough? scsi = null, ProgressList? progress = null,
        CancellationToken ct = default, TimeSpan? timeout = null, NvmeFirmwareEraser? eraser = null) =>
        (eraser ?? Eraser()).ExecuteAsync(Session(nvme, scsi), method, timeout, progress, new EraseLog(), ct).GetAwaiter().GetResult();

    private static MethodCapability Cap(IReadOnlyList<MethodCapability> caps, EraseMethod m) => caps.Single(c => c.Method == m);

    /// <summary>Log that reports "in progress" for the given number of reads after a sanitize started, then the final state.</summary>
    private static void SimulateSanitize(FakeNvme nvme, int inProgressReads = 2, ushort finalSstat = 1, uint? finalScdw10 = null)
    {
        bool started = false;
        uint cdw10 = 0;
        int remaining = inProgressReads;
        nvme.OnAdmin = c =>
        {
            started = true;
            cdw10 = c.Cdw10;
            return new NvmeCommandResult { Win32Error = 0, ReturnStatus = 1 };
        };
        nvme.SanitizeLog = () =>
        {
            if (!started) return NvmeData.SanitizeLog(0);
            if (remaining-- > 0) return NvmeData.SanitizeLog(2, cdw10, sprog: 0x8000);
            return NvmeData.SanitizeLog(finalSstat, finalScdw10 ?? cdw10);
        };
    }

    // ---- probe -----------------------------------------------------------------------------------------------

    [Fact]
    public void Probe_NotNvme_IsWrongProtocol()
    {
        var nvme = new FakeNvme();
        foreach (var session in new[] { Session(null), Session(nvme, bus: BusType.Sata) })
        {
            var caps = Eraser().Probe(session, Win11, new EraseLog());
            Assert.Equal(4, caps.Count);
            Assert.All(caps, c => Assert.Equal(CapabilityBlockReason.WrongProtocol, c.BlockReason));
        }
        Assert.Equal(0, nvme.LogReads);
    }

    [Fact]
    public void Probe_Windows11_SanitizeAvailable_FormatUnconfirmed()
    {
        var nvme = new FakeNvme { SanitizeLog = () => NvmeData.SanitizeLog(0, cryptoSeconds: 5, blockSeconds: 90) };
        var caps = Eraser().Probe(Session(nvme), Win11, new EraseLog());
        Assert.Equal(
            [EraseMethod.NvmeSanitizeCryptoErase, EraseMethod.NvmeSanitizeBlockErase, EraseMethod.NvmeFormatCryptoErase, EraseMethod.NvmeFormatUserDataErase],
            caps.Select(c => c.Method));
        Assert.Equal(MethodAvailability.Available, Cap(caps, EraseMethod.NvmeSanitizeCryptoErase).Availability);
        Assert.Equal(TimeSpan.FromSeconds(5), Cap(caps, EraseMethod.NvmeSanitizeCryptoErase).EstimatedDuration);
        Assert.Equal(TimeSpan.FromSeconds(90), Cap(caps, EraseMethod.NvmeSanitizeBlockErase).EstimatedDuration);
        Assert.Equal(MethodAvailability.AvailableUnconfirmed, Cap(caps, EraseMethod.NvmeFormatCryptoErase).Availability);
        Assert.Equal(CapabilityBlockReason.RestrictedByOperatingSystem, Cap(caps, EraseMethod.NvmeFormatUserDataErase).BlockReason);
        Assert.Empty(nvme.AdminCommands);
        Assert.All(caps, c => Assert.Equal(SanitizationLevel.Purge, c.SanitizationLevel));
    }

    [Fact]
    public void Probe_Windows10_SanitizeUnconfirmed_WinPe_AllAvailable()
    {
        var caps = Eraser().Probe(Session(new FakeNvme()), Win10, new EraseLog());
        Assert.Equal(MethodAvailability.AvailableUnconfirmed, Cap(caps, EraseMethod.NvmeSanitizeCryptoErase).Availability);
        caps = Eraser().Probe(Session(new FakeNvme()), WinPe, new EraseLog());
        Assert.All(caps, c => Assert.Equal(MethodAvailability.Available, c.Availability));
    }

    [Fact]
    public void Probe_FeatureBitsGateEachMethod()
    {
        var caps = Eraser().Probe(Session(new FakeNvme { Controller = NvmeData.Controller(oacs: 0, sanicap: 0x2, fna: 0) }), WinPe, new EraseLog());
        Assert.Equal(MethodAvailability.NotSupported, Cap(caps, EraseMethod.NvmeSanitizeCryptoErase).Availability);
        Assert.Equal(MethodAvailability.Available, Cap(caps, EraseMethod.NvmeSanitizeBlockErase).Availability);
        Assert.Equal(MethodAvailability.NotSupported, Cap(caps, EraseMethod.NvmeFormatCryptoErase).Availability);
        Assert.Equal(MethodAvailability.NotSupported, Cap(caps, EraseMethod.NvmeFormatUserDataErase).Availability);

        // Format supported but crypto erase (FNA bit 2) is not; only the overwrite sanitize action is advertised.
        caps = Eraser().Probe(Session(new FakeNvme { Controller = NvmeData.Controller(oacs: 2, sanicap: 0x4, fna: 0) }), WinPe, new EraseLog());
        Assert.Equal(MethodAvailability.NotSupported, Cap(caps, EraseMethod.NvmeSanitizeCryptoErase).Availability);
        Assert.Equal(MethodAvailability.NotSupported, Cap(caps, EraseMethod.NvmeSanitizeBlockErase).Availability);
        Assert.Equal(MethodAvailability.NotSupported, Cap(caps, EraseMethod.NvmeFormatCryptoErase).Availability);
        Assert.Equal(MethodAvailability.Available, Cap(caps, EraseMethod.NvmeFormatUserDataErase).Availability);
    }

    [Fact]
    public void Probe_MultipleNamespaces_BlocksEverything()
    {
        var caps = Eraser().Probe(Session(new FakeNvme { Controller = NvmeData.Controller(nn: 2) }), WinPe, new EraseLog());
        Assert.All(caps, c =>
        {
            Assert.Equal(MethodAvailability.Blocked, c.Availability);
            Assert.Equal(CapabilityBlockReason.MultipleNamespaces, c.BlockReason);
            Assert.NotEqual("", c.BlockReasonText);
        });
    }

    [Fact]
    public void SingleNamespaceCheck_IsConservative()
    {
        static NvmeIdentifyController C(byte[] d) => NvmeIdentifyController.Parse(d);
        static NvmeIdentifyNamespace N(ulong cap) => NvmeIdentifyNamespace.Parse(NvmeData.Namespace(nvmcap: cap));
        static byte[] Managed(ulong total, ulong unallocated, uint nn = 32)
        {
            var d = NvmeData.Controller(oacs: 0x000A, nn: nn);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(d.AsSpan(280), total);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(d.AsSpan(296), unallocated);
            return d;
        }

        Assert.True(NvmeFirmwareEraser.IsSingleNamespace(C(NvmeData.Controller(nn: 1)), null));
        Assert.False(NvmeFirmwareEraser.IsSingleNamespace(C(NvmeData.Controller(nn: 2)), N(500)));       // no namespace management: unknown
        Assert.True(NvmeFirmwareEraser.IsSingleNamespace(C(Managed(1000, 0)), N(1000)));                  // all capacity is this namespace
        Assert.True(NvmeFirmwareEraser.IsSingleNamespace(C(Managed(1000, 400)), N(600)));
        Assert.False(NvmeFirmwareEraser.IsSingleNamespace(C(Managed(1000, 0)), N(600)));                  // 400 belong to another namespace
        Assert.False(NvmeFirmwareEraser.IsSingleNamespace(C(Managed(1000, 0)), N(0)));                    // capacity not reported
        Assert.False(NvmeFirmwareEraser.IsSingleNamespace(C(Managed(1000, 0)), null));
        Assert.False(NvmeFirmwareEraser.IsSingleNamespace(C(Managed(100, 1000)), N(600)));                // inconsistent data
    }

    [Fact]
    public void Probe_Failures_AreUnknownOrBlocked_NeverSelectable()
    {
        var caps = Eraser().Probe(Session(new FakeNvme { ControllerError = 1117 }), WinPe, new EraseLog());
        Assert.All(caps, c =>
        {
            Assert.Equal(MethodAvailability.Unknown, c.Availability);
            Assert.Equal(1117, c.ProbeStatus!.Win32Error);
        });

        caps = Eraser().Probe(Session(new FakeNvme { Controller = new byte[4096] }), WinPe, new EraseLog());
        Assert.All(caps, c => Assert.Equal(13, c.ProbeStatus!.Win32Error));

        // Sanitize log unreadable → sanitize cannot be confirmed → not selectable; format still is.
        caps = Eraser().Probe(Session(new FakeNvme { SanitizeLog = () => null }), WinPe, new EraseLog());
        Assert.False(Cap(caps, EraseMethod.NvmeSanitizeCryptoErase).IsSelectable);
        Assert.True(Cap(caps, EraseMethod.NvmeFormatCryptoErase).IsSelectable);

        // Identify Namespace unreadable → the LBA format is unknown → no format.
        caps = Eraser().Probe(Session(new FakeNvme { NamespaceError = 1 }), WinPe, new EraseLog());
        Assert.False(Cap(caps, EraseMethod.NvmeFormatCryptoErase).IsSelectable);
        Assert.True(Cap(caps, EraseMethod.NvmeSanitizeCryptoErase).IsSelectable);

        caps = Eraser().Probe(Session(new FakeNvme { SanitizeLog = () => NvmeData.SanitizeLog(2) }), WinPe, new EraseLog());
        Assert.All(caps, c => Assert.Equal(CapabilityBlockReason.SanitizeInProgress, c.BlockReason));
        Assert.All(caps, c => Assert.False(c.IsSelectable));

        // Failure mode: only a new sanitize may run.
        caps = Eraser().Probe(Session(new FakeNvme { SanitizeLog = () => NvmeData.SanitizeLog(3) }), WinPe, new EraseLog());
        Assert.True(Cap(caps, EraseMethod.NvmeSanitizeBlockErase).IsSelectable);
        Assert.Equal(CapabilityBlockReason.PreviousSanitizeFailed, Cap(caps, EraseMethod.NvmeSanitizeBlockErase).BlockReason);
        Assert.False(Cap(caps, EraseMethod.NvmeFormatCryptoErase).IsSelectable);
    }

    // ---- sanitize --------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(EraseMethod.NvmeSanitizeCryptoErase, 4u)]
    [InlineData(EraseMethod.NvmeSanitizeBlockErase, 2u)]
    public void Sanitize_Direct_SucceedsWhenLogConfirms(EraseMethod method, uint sanact)
    {
        var nvme = new FakeNvme();
        SimulateSanitize(nvme, inProgressReads: 3);
        var progress = new ProgressList();
        using var cts = new CancellationTokenSource();
        progress.OnReport = _ => cts.Cancel();
        var scsi = FakeScsi.Unsupported();
        var attempt = Execute(nvme, method, scsi, progress, cts.Token);

        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        var command = Assert.Single(nvme.AdminCommands);
        Assert.Equal(0x84, command.Opcode);
        Assert.Equal(sanact, command.Cdw10); // AUSE = 0, no overwrite fields, no-deallocate = 0
        Assert.Equal(0u, command.Cdw11);
        Assert.Empty(scsi.Commands);
        Assert.Contains(progress.Items, p => p.Percent == 50.0);
        Assert.True(attempt.DeviceStateChanged);
    }

    [Theory]
    [InlineData(4)]   // succeeded with forced deallocation
    [InlineData(1)]
    public void Sanitize_SuccessStates(int sstat)
    {
        var nvme = new FakeNvme();
        SimulateSanitize(nvme, finalSstat: (ushort)sstat);
        Assert.Equal(AttemptOutcome.Succeeded, Execute(nvme, EraseMethod.NvmeSanitizeBlockErase).Outcome);
    }

    [Fact]
    public void Sanitize_LogReportsFailed_IsFailure_BlocksFallback()
    {
        var nvme = new FakeNvme();
        SimulateSanitize(nvme, finalSstat: 3);
        var attempt = Execute(nvme, EraseMethod.NvmeSanitizeBlockErase);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        Assert.Single(attempt.CriticalWarnings);
    }

    [Theory]
    [InlineData(0)]   // never sanitized
    [InlineData(5)]   // reserved
    public void Sanitize_LogEndsInNonSuccessState_IsFailure(int sstat)
    {
        var nvme = new FakeNvme();
        SimulateSanitize(nvme, finalSstat: (ushort)sstat);
        var attempt = Execute(nvme, EraseMethod.NvmeSanitizeBlockErase);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.DeviceStateChanged);
    }

    [Fact]
    public void Sanitize_SuccessOfADifferentAction_IsNotOurSuccess()
    {
        var nvme = new FakeNvme();
        SimulateSanitize(nvme, finalScdw10: 2); // log says a BLOCK erase succeeded; we asked for crypto erase
        Assert.Equal(AttemptOutcome.Failed, Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase).Outcome);
    }

    [Theory]
    [InlineData(317, EraseMethod.NvmeSanitizeCryptoErase, 0x03)]
    [InlineData(50, EraseMethod.NvmeSanitizeBlockErase, 0x02)]
    [InlineData(1, EraseMethod.NvmeSanitizeBlockErase, 0x02)]
    public void Sanitize_FallsBackToScsiSanitize_WhenProtocolCommandIsRefused(int win32, EraseMethod method, int serviceAction)
    {
        var nvme = new FakeNvme();
        bool done = false;
        nvme.OnAdmin = _ => new NvmeCommandResult { Win32Error = win32 };
        uint sanact = method == EraseMethod.NvmeSanitizeCryptoErase ? 4u : 2u;
        nvme.SanitizeLog = () => done ? NvmeData.SanitizeLog(1, sanact) : NvmeData.SanitizeLog(1, 0x2 ^ 0x6 ^ sanact);
        var scsi = new FakeScsi(c =>
        {
            done = true;
            return new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0 };
        });

        var attempt = Execute(nvme, method, scsi, timeout: TimeSpan.FromMinutes(20));

        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        var command = Assert.Single(scsi.Commands);
        Assert.Equal(new byte[] { 0x48, (byte)serviceAction, 0, 0, 0, 0, 0, 0, 0, 0 }, command.Cdb); // IMMED = 0, AUSE = 0
        Assert.Equal(DataDirection.None, command.Direction);
        Assert.Equal(1200, command.TimeoutSeconds); // blocking: must cover the whole operation
    }

    [Fact]
    public void Sanitize_BothPathsRefused_IsNotAttempted_EvenWithStaleSuccessInLog()
    {
        var nvme = new FakeNvme
        {
            OnAdmin = _ => new NvmeCommandResult { Win32Error = 317 },
            SanitizeLog = () => NvmeData.SanitizeLog(1, 4), // an OLD successful crypto erase
        };
        var scsi = new FakeScsi(_ => new ScsiCommandResult
        {
            Win32Error = 0, ScsiStatus = 2, Sense = [0x70, 0, 0x05, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0x20, 0x00, 0, 0, 0, 0],
        });
        var attempt = Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase, scsi);
        Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
        Assert.False(attempt.DeviceStateChanged);
        Assert.Equal(317, attempt.Status!.Win32Error);
        Assert.Contains("sense=5/20/00", attempt.FailureMessage);
    }

    [Fact]
    public void Sanitize_ProtocolCommandReturnsErrorStatus_TriesScsi_ThenNotAttempted()
    {
        var nvme = new FakeNvme { OnAdmin = _ => new NvmeCommandResult { Win32Error = 0, ReturnStatus = 2, ErrorCode = 0x4004 } };
        var scsi = FakeScsi.Unsupported(50);
        var attempt = Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase, scsi);
        Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
        Assert.Single(scsi.Commands);
        Assert.Equal(0x4004u, attempt.Status!.NvmeStatus);
    }

    [Fact]
    public void Sanitize_AmbiguousStart_IsFailed_NotRetriedOverScsi()
    {
        var nvme = new FakeNvme { OnAdmin = _ => new NvmeCommandResult { Win32Error = 121 } };
        var scsi = FakeScsi.Unsupported();
        var attempt = Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase, scsi);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.DeviceStateChanged);
        Assert.Empty(scsi.Commands);

        // SCSI path times out without the log showing progress: also ambiguous.
        nvme = new FakeNvme { OnAdmin = _ => new NvmeCommandResult { Win32Error = 317 } };
        attempt = Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase, FakeScsi.Unsupported(121));
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.DeviceStateChanged);
    }

    [Fact]
    public void Sanitize_ErrorButLogShowsInProgress_IsFollowedToTheEnd()
    {
        var nvme = new FakeNvme();
        SimulateSanitize(nvme);
        var inner = nvme.OnAdmin;
        nvme.OnAdmin = c =>
        {
            inner(c);
            return new NvmeCommandResult { Win32Error = 121 };
        };
        Assert.Equal(AttemptOutcome.Succeeded, Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase).Outcome);
    }

    [Fact]
    public void Sanitize_Preconditions()
    {
        // Not advertised.
        var nvme = new FakeNvme { Controller = NvmeData.Controller(sanicap: 0x2) };
        Assert.Equal(AttemptOutcome.NotAttempted, Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase).Outcome);
        Assert.Empty(nvme.AdminCommands);
        // Already running.
        nvme = new FakeNvme { SanitizeLog = () => NvmeData.SanitizeLog(2) };
        Assert.Equal(AttemptOutcome.NotAttempted, Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase).Outcome);
        Assert.Empty(nvme.AdminCommands);
        // Log unreadable.
        nvme = new FakeNvme { SanitizeLog = () => null };
        Assert.Equal(AttemptOutcome.NotAttempted, Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase).Outcome);
        Assert.Empty(nvme.AdminCommands);
        // Multiple namespaces.
        nvme = new FakeNvme { Controller = NvmeData.Controller(nn: 8) };
        foreach (var method in new[] { EraseMethod.NvmeSanitizeCryptoErase, EraseMethod.NvmeFormatCryptoErase })
            Assert.Equal(AttemptOutcome.NotAttempted, Execute(nvme, method).Outcome);
        Assert.Empty(nvme.AdminCommands);
        // Identify fails.
        nvme = new FakeNvme { ControllerError = 5 };
        var attempt = Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase);
        Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
        Assert.Equal(5, attempt.Status!.Win32Error);
        // Canceled before anything.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        nvme = new FakeNvme();
        Assert.Equal(AttemptOutcome.Canceled, Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase, ct: cts.Token).Outcome);
        Assert.Empty(nvme.AdminCommands);
    }

    [Fact]
    public void Sanitize_Timeout_BlocksFallback()
    {
        var nvme = new FakeNvme();
        SimulateSanitize(nvme, inProgressReads: int.MaxValue);
        var attempt = Execute(nvme, EraseMethod.NvmeSanitizeBlockErase, timeout: TimeSpan.FromMilliseconds(30));
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        Assert.Single(attempt.CriticalWarnings);
    }

    [Fact]
    public void Sanitize_LogLostWhilePolling_IsFailure()
    {
        var nvme = new FakeNvme();
        bool started = false;
        nvme.OnAdmin = _ => { started = true; return new NvmeCommandResult { Win32Error = 0, ReturnStatus = 1 }; };
        nvme.SanitizeLog = () => started ? null : NvmeData.SanitizeLog(0);
        var attempt = Execute(nvme, EraseMethod.NvmeSanitizeBlockErase, eraser: new NvmeFirmwareEraser { PollInterval = TimeSpan.Zero, MaxConsecutivePollFailures = 2 });
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
    }

    // ---- format ----------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(EraseMethod.NvmeFormatCryptoErase, 0x402u)]
    [InlineData(EraseMethod.NvmeFormatUserDataErase, 0x202u)]
    public void Format_KeepsLbaFormat_AndSucceedsOnSuccessStatus(EraseMethod method, uint cdw10)
    {
        var nvme = new FakeNvme { Namespace = NvmeData.Namespace(flbas: 0x02) };
        var progress = new ProgressList();
        var attempt = Execute(nvme, method, progress: progress, timeout: TimeSpan.FromMinutes(5));

        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        var command = Assert.Single(nvme.AdminCommands);
        Assert.Equal(0x80, command.Opcode);
        Assert.Equal(cdw10, command.Cdw10);
        Assert.Equal(1u, command.NamespaceId); // NN == 1 → the only possible NSID
        Assert.True(command.AdapterRequest);
        Assert.Equal(300, command.TimeoutSeconds);
        Assert.Null(Assert.Single(progress.Items).Percent);
    }

    [Theory]
    [InlineData(1, 0u, 0u, AttemptOutcome.NotAttempted, false, false)]       // ERROR_INVALID_FUNCTION
    [InlineData(317, 0u, 0u, AttemptOutcome.NotAttempted, false, false)]
    [InlineData(0, 0xFFu, 0u, AttemptOutcome.NotAttempted, false, false)]    // STORAGE_PROTOCOL_STATUS_NOT_SUPPORTED
    [InlineData(0, 3u, 0u, AttemptOutcome.NotAttempted, false, false)]       // INVALID_REQUEST
    [InlineData(0, 2u, 0x4004u, AttemptOutcome.Failed, true, false)]         // device error: may have started
    [InlineData(1117, 0u, 0u, AttemptOutcome.Failed, true, false)]
    [InlineData(121, 0u, 0u, AttemptOutcome.Failed, true, true)]             // time-out: may still be running
    [InlineData(55, 0u, 0u, AttemptOutcome.Failed, true, true)]
    public void Format_FailureClassification(int win32, uint returnStatus, uint errorCode, AttemptOutcome outcome, bool changed, bool blocks)
    {
        var nvme = new FakeNvme { OnAdmin = _ => new NvmeCommandResult { Win32Error = win32, ReturnStatus = returnStatus, ErrorCode = errorCode } };
        var attempt = Execute(nvme, EraseMethod.NvmeFormatUserDataErase);
        Assert.Equal(outcome, attempt.Outcome);
        Assert.Equal(changed, attempt.DeviceStateChanged);
        Assert.Equal(blocks, attempt.BlocksFallback);
        Assert.Equal(win32, attempt.Status!.Win32Error);
        Assert.Equal(returnStatus, attempt.Status.StorageProtocolStatus);
        Assert.NotEqual("", attempt.FailureMessage);
    }

    [Fact]
    public void Format_Preconditions()
    {
        var nvme = new FakeNvme { Controller = NvmeData.Controller(oacs: 0) };
        Assert.Equal(AttemptOutcome.NotAttempted, Execute(nvme, EraseMethod.NvmeFormatUserDataErase).Outcome);
        nvme = new FakeNvme { Controller = NvmeData.Controller(fna: 0) };
        Assert.Equal(AttemptOutcome.NotAttempted, Execute(nvme, EraseMethod.NvmeFormatCryptoErase).Outcome);
        Assert.Equal(AttemptOutcome.Succeeded, Execute(nvme, EraseMethod.NvmeFormatUserDataErase).Outcome);
        nvme = new FakeNvme { NamespaceError = 1 };
        Assert.Equal(AttemptOutcome.NotAttempted, Execute(nvme, EraseMethod.NvmeFormatUserDataErase).Outcome);
        Assert.Empty(nvme.AdminCommands);
        // Extended LBA format index: a Format would silently change the block size, so it is never sent or offered.
        nvme = new FakeNvme { Namespace = NvmeData.Namespace(flbas: 0x21) };
        Assert.Equal(AttemptOutcome.NotAttempted, Execute(nvme, EraseMethod.NvmeFormatUserDataErase).Outcome);
        Assert.Empty(nvme.AdminCommands);
        var caps = Eraser().Probe(Session(nvme), WinPe, new EraseLog());
        Assert.False(Cap(caps, EraseMethod.NvmeFormatUserDataErase).IsSelectable);
        Assert.False(Cap(caps, EraseMethod.NvmeFormatCryptoErase).IsSelectable);
        Assert.True(Cap(caps, EraseMethod.NvmeSanitizeCryptoErase).IsSelectable);
    }

    [Fact]
    public async Task Execute_RejectsWrongFamilyAndNonExclusive_AndTransportExceptions()
    {
        var eraser = Eraser();
        await Assert.ThrowsAsync<ArgumentException>(() => eraser.ExecuteAsync(Session(new FakeNvme()), EraseMethod.AtaSecurityErase, null, null, new EraseLog(), default));
        var shared = new FakeSession { Disk = TestDisks.Disk(Size, BusType.Nvme), RawDisk = new FakeRawDisk(Size), Nvme = new FakeNvme(), IsExclusive = false };
        await Assert.ThrowsAsync<ArgumentException>(() => eraser.ExecuteAsync(shared, EraseMethod.NvmeFormatCryptoErase, null, null, new EraseLog(), default));

        var nvme = new FakeNvme { OnAdmin = _ => throw new InvalidOperationException("driver bug") };
        var attempt = Execute(nvme, EraseMethod.NvmeFormatUserDataErase);
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.NotEqual(AttemptOutcome.Succeeded, Execute(nvme, EraseMethod.NvmeSanitizeCryptoErase).Outcome);
    }
}

public class ReinitializeMediaEraserTests
{
    private const int Size = 1024 * 1024;
    private static readonly FakeEnvironment Win11 = new();

    private static ReinitializeMediaEraser Eraser() => new(null, new Random(3)) { PollInterval = TimeSpan.Zero };

    private static MethodAttempt Execute(FakeSession session, CancellationToken ct = default) =>
        Eraser().ExecuteAsync(session, EraseMethod.WindowsReinitializeMedia, null, null, new EraseLog(), ct).GetAwaiter().GetResult();

    private static FakeSession Session(FakeRawDisk disk, Func<ReinitializeMediaOptions?, Win32Result> ioctl, FakeNvme? nvme = null) => new()
    {
        Disk = TestDisks.Disk(Size, nvme is null ? BusType.Sata : BusType.Nvme),
        RawDisk = disk,
        Nvme = nvme,
        OnReinitialize = ioctl,
    };

    [Fact]
    public void Nvme_MultipleNamespaces_OrUnreadableIdentify_IsNeverSelectable_AndNeverSent()
    {
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();

        // Two or more namespaces: another namespace of this controller may be the system disk.
        var session = Session(disk, _ => Win32Result.Success, new FakeNvme { Controller = NvmeData.Controller(nn: 2) });
        var cap = Assert.Single(Eraser().Probe(session, Win11, new EraseLog()));
        Assert.Equal(MethodAvailability.Blocked, cap.Availability);
        Assert.Equal(CapabilityBlockReason.MultipleNamespaces, cap.BlockReason);
        Assert.False(cap.IsSelectable);
        var attempt = Execute(session);
        Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
        Assert.False(attempt.DeviceStateChanged);
        Assert.Empty(session.ReinitializeCalls);

        // Identify Controller unreadable: unknown, not selectable, never sent.
        session = Session(disk, _ => Win32Result.Success, new FakeNvme { ControllerError = 5 });
        cap = Assert.Single(Eraser().Probe(session, Win11, new EraseLog()));
        Assert.Equal(MethodAvailability.Unknown, cap.Availability);
        Assert.False(cap.IsSelectable);
        Assert.Equal(AttemptOutcome.NotAttempted, Execute(session).Outcome);
        Assert.Empty(session.ReinitializeCalls);

        // NVMe bus but no NVMe query channel at all.
        session = new FakeSession { Disk = TestDisks.Disk(Size, BusType.Nvme), RawDisk = disk, OnReinitialize = _ => Win32Result.Success };
        Assert.False(Assert.Single(Eraser().Probe(session, Win11, new EraseLog())).IsSelectable);
        Assert.Equal(AttemptOutcome.NotAttempted, Execute(session).Outcome);
        Assert.Empty(session.ReinitializeCalls);

        // Single namespace: still offered.
        session = Session(disk, _ => Win32Result.Success, new FakeNvme());
        Assert.Equal(MethodAvailability.AvailableUnconfirmed, Assert.Single(Eraser().Probe(session, Win11, new EraseLog())).Availability);
    }

    [Fact]
    public void Nvme_TransientLogReadFailure_WhileSanitizing_IsNotTreatedAsFinished()
    {
        // before: idle; after the IOCTL: in progress, one failed read, in progress, success.
        var sequence = new Queue<byte[]?>(new[]
        {
            NvmeData.SanitizeLog(0), NvmeData.SanitizeLog(2, sprog: 100), null, NvmeData.SanitizeLog(2, sprog: 200), NvmeData.SanitizeLog(1, 2),
        });
        var nvme = new FakeNvme { SanitizeLog = () => sequence.Count > 0 ? sequence.Dequeue() : NvmeData.SanitizeLog(1, 2) };
        var attempt = Execute(Session(new FakeRawDisk(Size), _ => Win32Result.Success, nvme));
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Empty(sequence);
    }

    [Fact]
    public void Nvme_LogLostAfterTheIoctl_BlocksFallback_UnlessItWasNeverReadable()
    {
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();
        bool sent = false;
        var nvme = new FakeNvme { SanitizeLog = () => sent ? null : NvmeData.SanitizeLog(0) };
        var eraser = new ReinitializeMediaEraser(null, new Random(3)) { PollInterval = TimeSpan.Zero, MaxConsecutivePollFailures = 3 };
        var session = Session(disk, _ => { sent = true; return Win32Result.Success; }, nvme);
        var attempt = eraser.ExecuteAsync(session, EraseMethod.WindowsReinitializeMedia, null, null, new EraseLog(), default).GetAwaiter().GetResult();
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback); // a sanitize may still be running: nothing may be piled on top
        Assert.Single(attempt.CriticalWarnings);

        // The log was never readable: read-back evidence decides, as before.
        nvme = new FakeNvme { SanitizeLog = () => null };
        attempt = Execute(Session(disk, _ => { disk.Fill(0); return Win32Result.Success; }, nvme));
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
    }

    [Fact]
    public void Probe_IsUnconfirmed_OrNotSupportedOnOldWindows()
    {
        var session = Session(new FakeRawDisk(Size), _ => Win32Result.Success);
        var cap = Assert.Single(Eraser().Probe(session, Win11, new EraseLog()));
        Assert.Equal(EraseMethod.WindowsReinitializeMedia, cap.Method);
        Assert.Equal(MethodAvailability.AvailableUnconfirmed, cap.Availability);
        Assert.Equal(SanitizationLevel.Unknown, cap.SanitizationLevel);
        Assert.Empty(session.ReinitializeCalls);

        var old = Assert.Single(Eraser().Probe(session, new FakeEnvironment { OSVersion = new Version(10, 0, 10586) }, new EraseLog()));
        Assert.Equal(MethodAvailability.NotSupported, old.Availability);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(50)]
    [InlineData(5)]
    public void Refused_IsNotAttempted(int win32)
    {
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();
        var attempt = Execute(Session(disk, _ => new Win32Result(win32)));
        Assert.Equal(AttemptOutcome.NotAttempted, attempt.Outcome);
        Assert.Equal(win32, attempt.Status!.Win32Error);
        Assert.False(attempt.DeviceStateChanged);
    }

    [Fact]
    public void TrueReturn_WithDataGone_IsSuccess()
    {
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();
        var session = Session(disk, _ => { disk.Fill(0); return Win32Result.Success; });
        var attempt = Execute(session);
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);
        Assert.Equal(VerificationOutcome.Passed, attempt.Verification);
        var options = Assert.Single(session.ReinitializeCalls);
        Assert.NotNull(options);
        Assert.Equal(ReinitializeSanitizeMethod.Default, options!.Method);
        Assert.True(options.TimeoutSeconds > 0);
    }

    [Fact]
    public void TrueReturn_WithDataStillThere_IsFailure()
    {
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();
        var attempt = Execute(Session(disk, _ => Win32Result.Success));
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(VerificationOutcome.Failed, attempt.Verification);
        Assert.False(attempt.BlocksFallback);
    }

    [Fact]
    public void TrueReturn_OnBlankDisk_CannotBeConfirmed_IsNotSuccess()
    {
        var attempt = Execute(Session(new FakeRawDisk(Size), _ => Win32Result.Success));
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.Equal(VerificationOutcome.Inconclusive, attempt.Verification);
        Assert.False(attempt.BlocksFallback);
        Assert.True(attempt.DeviceStateChanged);
    }

    [Fact]
    public void ParameterError_RetriesLegacyNullForm()
    {
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();
        var session = Session(disk, o =>
        {
            if (o is not null) return new Win32Result(87);
            disk.Fill(0);
            return Win32Result.Success;
        });
        Assert.Equal(AttemptOutcome.Succeeded, Execute(session).Outcome);
        Assert.Equal(2, session.ReinitializeCalls.Count);
        Assert.Null(session.ReinitializeCalls[1]);
    }

    [Fact]
    public void Nvme_LogChangedToSuccess_ConfirmsEvenOnBlankDisk_StaleSuccessDoesNot()
    {
        bool done = false;
        var nvme = new FakeNvme { SanitizeLog = () => done ? NvmeData.SanitizeLog(1, 4) : NvmeData.SanitizeLog(0) };
        var attempt = Execute(Session(new FakeRawDisk(Size), _ => { done = true; return Win32Result.Success; }, nvme));
        Assert.Equal(AttemptOutcome.Succeeded, attempt.Outcome);

        var stale = new FakeNvme { SanitizeLog = () => NvmeData.SanitizeLog(1, 4) };
        attempt = Execute(Session(new FakeRawDisk(Size), _ => Win32Result.Success, stale));
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
    }

    [Fact]
    public void Nvme_LogReportsFailed_IsFailure_EvenIfDataChanged()
    {
        bool done = false;
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();
        var nvme = new FakeNvme { SanitizeLog = () => done ? NvmeData.SanitizeLog(3, 4) : NvmeData.SanitizeLog(0) };
        var attempt = Execute(Session(disk, _ => { done = true; disk.FillRandom(99); return Win32Result.Success; }, nvme));
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
    }

    [Fact]
    public void Timeout_Or_DeviceGone_BlocksFallback_And_CancelBeforeStart()
    {
        var disk = new FakeRawDisk(Size);
        var attempt = Execute(Session(disk, _ => new Win32Result(121)));
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.True(attempt.BlocksFallback);
        attempt = Execute(Session(disk, _ => new Win32Result(1117)));
        Assert.Equal(AttemptOutcome.Failed, attempt.Outcome);
        Assert.False(attempt.BlocksFallback);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var session = Session(disk, _ => Win32Result.Success);
        Assert.Equal(AttemptOutcome.Canceled, Execute(session, cts.Token).Outcome);
        Assert.Empty(session.ReinitializeCalls);
    }
}

public class FirmwareVerifierTests
{
    private const int Size = 4 * 1024 * 1024;

    private static FirmwareVerification Check(FakeRawDisk disk, Action<FakeRawDisk> erase, VerifyMode mode = VerifyMode.Sample, int samples = 16)
    {
        var baseline = FirmwareVerifier.Capture(disk, new EraseLog(), samples, new Random(5));
        erase(disk);
        return FirmwareVerifier.Verify(disk, baseline, mode, new EraseLog(), default);
    }

    [Fact]
    public void Capture_TakesFirstLastAndRandomBlocks()
    {
        var disk = new FakeRawDisk(Size + 512);
        disk.FillRandom();
        var baseline = FirmwareVerifier.Capture(disk, new EraseLog(), 10, new Random(5));
        Assert.Equal(12, baseline.Samples.Count);
        Assert.Equal(0, baseline.Samples[0].Offset);
        Assert.Equal(Size - 65536, baseline.Samples[^1].Offset);
        Assert.Equal(12, baseline.InformativeCount);
        Assert.Equal(0, disk.WriteCalls);
    }

    [Fact]
    public void Changed_Data_Passes()
    {
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();
        var result = Check(disk, d => d.FillRandom(2));
        Assert.Equal(VerificationOutcome.Passed, result.Outcome);
        Assert.Equal(18, result.Changed);
        Assert.Equal(VerificationOutcome.Passed, Check(disk, d => d.Fill(0)).Outcome);
    }

    [Fact]
    public void Unchanged_Data_Fails()
    {
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();
        var result = Check(disk, _ => { });
        Assert.Equal(VerificationOutcome.Failed, result.Outcome);
        Assert.Equal(18, result.Unchanged);

        // One surviving block out of many is still a failure.
        disk.FillRandom();
        var original = disk.Data.AsSpan(0, 65536).ToArray();
        result = Check(disk, d => { d.Fill(0); original.CopyTo(d.Data, 0); });
        Assert.Equal(VerificationOutcome.Failed, result.Outcome);
        Assert.Equal(1, result.Unchanged);
    }

    [Theory]
    [InlineData(0x00)]
    [InlineData(0xFF)]
    public void BlankDisk_IsInconclusive_InSampleMode(byte fill)
    {
        var disk = new FakeRawDisk(Size);
        disk.Fill(fill);
        var result = Check(disk, _ => { });
        Assert.Equal(VerificationOutcome.Inconclusive, result.Outcome);
        Assert.Equal(0, result.Unchanged);
    }

    [Fact]
    public void FullMode_WholeDiskZero_Passes_ReadErrorsAreInconclusive()
    {
        var disk = new FakeRawDisk(Size);
        var result = Check(disk, _ => { }, VerifyMode.Full);
        Assert.Equal(VerificationOutcome.Passed, result.Outcome);
        Assert.True(result.WholeDiskZero);

        disk.FillRandom();
        result = Check(disk, d => d.FillRandom(4), VerifyMode.Full);
        Assert.Equal(VerificationOutcome.Passed, result.Outcome);
        Assert.False(result.WholeDiskZero);

        disk.FillRandom();
        result = Check(disk, d => { d.Fill(0); d.ReadFault = (o, len) => len > 65536 ? 23 : null; }, VerifyMode.Full);
        Assert.Equal(VerificationOutcome.Inconclusive, result.Outcome);
        Assert.True(result.Unreadable > 0);
    }

    [Fact]
    public void UnreadableAfterErase_IsInconclusive_NotFailed_NotPassed()
    {
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();
        var result = Check(disk, d => d.ReadFault = (_, _) => 23);
        Assert.Equal(VerificationOutcome.Inconclusive, result.Outcome);
        Assert.Equal(18, result.Unreadable);
    }

    [Fact]
    public void UnreadableBeforeErase_IsIgnored_ModeNone_IsNotRequested_CancelThrows()
    {
        var disk = new FakeRawDisk(Size);
        disk.FillRandom();
        disk.ReadFault = (o, _) => o == 0 ? 23 : null;
        var baseline = FirmwareVerifier.Capture(disk, new EraseLog(), 4, new Random(1));
        Assert.False(baseline.Samples[0].Readable);
        disk.ReadFault = null;
        disk.FillRandom(8);
        Assert.Equal(VerificationOutcome.Passed, FirmwareVerifier.Verify(disk, baseline, VerifyMode.Sample, new EraseLog(), default).Outcome);
        Assert.Equal(VerificationOutcome.NotRequested, FirmwareVerifier.Verify(disk, baseline, VerifyMode.None, new EraseLog(), default).Outcome);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => FirmwareVerifier.Verify(disk, baseline, VerifyMode.Sample, new EraseLog(), cts.Token));
    }

    [Fact]
    public void TinyDisk_Works()
    {
        var disk = new FakeRawDisk(1536);
        disk.FillRandom();
        var result = Check(disk, d => d.Fill(0));
        Assert.Equal(VerificationOutcome.Passed, result.Outcome);
        Assert.Equal(1, result.Changed);
    }
}
