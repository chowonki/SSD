using SecureErase.Core;

namespace SecureErase.Tests;

public class ParserTests
{
    // ---- ATA IDENTIFY ----------------------------------------------------------------------------------------

    [Fact]
    public void AtaIdentify_DecodesByteSwappedStrings()
    {
        var id = AtaIdentifyData.Parse(new AtaIdentifyBuilder().Build());
        Assert.Equal("WD-WCC4E1234567", id.SerialNumber);
        Assert.Equal("80.00A80", id.FirmwareRevision);
        Assert.Equal("WDC WD40EFRX-68N32N0", id.ModelNumber);

        // Raw layout check: "AB" is stored as bytes 'B','A'.
        var raw = new byte[512];
        raw[54] = (byte)'B';
        raw[55] = (byte)'A';
        raw[56] = 0x00;       // non-printable becomes a space and is trimmed
        raw[57] = (byte)'C';
        Assert.Equal("ABC", AtaIdentifyData.Parse(raw).ModelNumber);
    }

    [Fact]
    public void AtaIdentify_RequiresFullBlock()
    {
        Assert.Throws<ArgumentException>(() => AtaIdentifyData.Parse(new byte[511]));
        var empty = AtaIdentifyData.Parse(new byte[512]);
        Assert.False(empty.Security.Supported);
        Assert.Equal("", empty.SerialNumber);
        Assert.Null(empty.IsSsd);
        Assert.Null(empty.SecurityEnabledWord85);
    }

    [Theory]
    [InlineData(0, "Supported")]
    [InlineData(1, "Enabled")]
    [InlineData(2, "Locked")]
    [InlineData(3, "Frozen")]
    [InlineData(4, "CountExpired")]
    [InlineData(5, "EnhancedEraseSupported")]
    public void AtaIdentify_Word128_EachBitMapsToExactlyOneFlag(int bit, string property)
    {
        var id = AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(128, (ushort)(1 << bit)).Build());
        var flags = new Dictionary<string, bool>
        {
            ["Supported"] = id.Security.Supported,
            ["Enabled"] = id.Security.Enabled,
            ["Locked"] = id.Security.Locked,
            ["Frozen"] = id.Security.Frozen,
            ["CountExpired"] = id.Security.CountExpired,
            ["EnhancedEraseSupported"] = id.Security.EnhancedEraseSupported,
        };
        foreach (var (name, value) in flags) Assert.Equal(name == property, value);
        Assert.False(id.MasterPasswordCapabilityMaximum);
        Assert.Equal((ushort)(1 << bit), id.SecurityStatusWord);
    }

    [Fact]
    public void AtaIdentify_Word128Bit8_And_Word92()
    {
        var id = AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(128, 0x0100).Word(92, 0xFFFE).Build());
        Assert.True(id.MasterPasswordCapabilityMaximum);
        Assert.False(id.Security.Supported);
        Assert.Equal(0xFFFE, id.MasterPasswordIdentifier);
    }

    [Theory]
    [InlineData(10, false, false, false, false, true)]
    [InlineData(12, true, false, false, false, false)]
    [InlineData(13, false, true, false, false, false)]
    [InlineData(14, false, false, true, false, false)]
    [InlineData(15, false, false, false, true, false)]
    [InlineData(11, false, false, false, false, false)]
    public void AtaIdentify_Word59_SanitizeBits(int bit, bool sanitize, bool crypto, bool overwrite, bool block, bool antifreeze)
    {
        var id = AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(59, (ushort)(1 << bit)).Build());
        Assert.Equal(sanitize, id.SanitizeSupported);
        Assert.Equal(crypto, id.CryptoScrambleSupported);
        Assert.Equal(overwrite, id.OverwriteExtSupported);
        Assert.Equal(block, id.BlockEraseSupported);
        Assert.Equal(antifreeze, id.SanitizeAntifreezeLockSupported);
    }

    [Fact]
    public void AtaIdentify_Words82_85_87()
    {
        var id = AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(82, 0x0002).Word(85, 0x0002).Build());
        Assert.True(id.SecurityFeatureSetSupported);
        Assert.True(id.EnabledWordsValid);
        Assert.True(id.SecurityEnabledWord85);

        Assert.False(AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(82, 0xFFFD).Build()).SecurityFeatureSetSupported);
        Assert.False(AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(85, 0xFFFD).Build()).SecurityEnabledWord85);

        // Word 87 bits 15:14 must be 01b for word 85 to be valid.
        foreach (ushort w87 in new ushort[] { 0x0000, 0x8000, 0xC000 })
        {
            var invalid = AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(85, 0x0002).Word(87, w87).Build());
            Assert.False(invalid.EnabledWordsValid);
            Assert.Null(invalid.SecurityEnabledWord85);
        }
    }

    [Theory]
    [InlineData(0x0000, null, false)]
    [InlineData(0x0001, 2, false)]
    [InlineData(0x0040, 128, false)]
    [InlineData(0x00FE, 508, false)]
    [InlineData(0x00FF, 510, true)]       // saturated short form: "more than 508 minutes"
    [InlineData(0x01FF, 510, true)]       // bits 15:8 are ignored in the short form
    [InlineData(0x8001, 2, false)]
    [InlineData(0x8100, 512, false)]      // extended form uses bits 14:0
    [InlineData(0xFFFF, 65534, true)]     // saturated extended form
    [InlineData(0x8000, null, false)]
    public void AtaIdentify_EraseTimeDecoding(int word, int? minutes, bool lowerBound)
    {
        var time = AtaIdentifyData.DecodeEraseTime((ushort)word, out bool isLowerBound);
        Assert.Equal(minutes is null ? null : TimeSpan.FromMinutes(minutes.Value), time);
        Assert.Equal(lowerBound, isLowerBound);
    }

    [Fact]
    public void AtaIdentify_Words89And90_AreNormalAndEnhanced()
    {
        var id = AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(89, 10).Word(90, 0x80FA).Build());
        Assert.Equal(TimeSpan.FromMinutes(20), id.Security.NormalEraseTime);
        Assert.Equal(TimeSpan.FromMinutes(500), id.Security.EnhancedEraseTime);
        Assert.False(id.NormalEraseTimeIsLowerBound);
        var saturated = AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(89, 255).Build());
        Assert.True(saturated.NormalEraseTimeIsLowerBound);
        Assert.Null(saturated.Security.EnhancedEraseTime);
    }

    [Theory]
    [InlineData(0x0000, null)]
    [InlineData(0x0001, true)]
    [InlineData(0x0002, null)]
    [InlineData(0x0400, null)]
    [InlineData(0x0401, false)]
    [InlineData(0x1C20, false)]   // 7200 rpm
    [InlineData(0xFFFE, false)]
    [InlineData(0xFFFF, null)]
    public void AtaIdentify_Word217_RotationRate(int word, bool? isSsd)
    {
        var id = AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(217, (ushort)word).Build());
        Assert.Equal(isSsd, id.IsSsd);
        Assert.Equal((ushort)word, id.NominalRotationRate);
    }

    [Fact]
    public void AtaIdentify_Trim_Encryption_Atapi_Capacity()
    {
        Assert.True(AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(169, 1).Build()).TrimSupported);
        Assert.False(AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(169, 0xFFFE).Build()).TrimSupported);
        Assert.True(AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(69, 1 << 4).Build()).EncryptsAllUserData);
        Assert.True(AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(0, 0x8000).Build()).IsAtapi);
        Assert.False(AtaIdentifyData.Parse(new AtaIdentifyBuilder().Word(0, 0x0040).Build()).IsAtapi);

        var lba48 = new AtaIdentifyBuilder().Word(100, 0x1234).Word(101, 0x0001).Word(60, 0xFFFF).Word(61, 0x0FFF).Build();
        Assert.Equal(0x11234UL, AtaIdentifyData.Parse(lba48).UserAddressableSectors);
        var lba28 = new AtaIdentifyBuilder().Word(83, 0x4000).Word(60, 0xFFFF).Word(61, 0x0FFF).Build();
        Assert.Equal(0x0FFFFFFFUL, AtaIdentifyData.Parse(lba28).UserAddressableSectors);
    }

    // ---- ATA sanitize status ---------------------------------------------------------------------------------

    [Theory]
    [InlineData(0x8000, true, false, false, false)]
    [InlineData(0x4000, false, true, false, false)]
    [InlineData(0x2000, false, false, true, false)]
    [InlineData(0x1000, false, false, false, true)]
    [InlineData(0x0FFF, false, false, false, false)]
    public void AtaSanitizeStatus_CountHighBits(int count, bool completed, bool inProgress, bool frozen, bool antifreeze)
    {
        var s = AtaSanitizeStatus.FromResult(SimulatedAtaDrive.Ok((ushort)count, 0x123456, high: true));
        Assert.True(s.CommandSucceeded);
        Assert.True(s.StatusBitsValid);
        Assert.Equal(completed, s.CompletedWithoutError);
        Assert.Equal(inProgress, s.InProgress);
        Assert.Equal(frozen, s.Frozen);
        Assert.Equal(antifreeze, s.Antifreeze);
        Assert.Equal(0x3456, s.ProgressRaw);
        if (inProgress) Assert.Equal(0x3456 * 100.0 / 65536, s.ProgressPercent);
        else Assert.Null(s.ProgressPercent);
    }

    [Fact]
    public void AtaSanitizeStatus_WithoutHighOrderBytes_NeverClaimsCompletion()
    {
        var s = AtaSanitizeStatus.FromResult(SimulatedAtaDrive.Ok(0x8000, 0, high: false));
        Assert.True(s.CommandSucceeded);
        Assert.False(s.StatusBitsValid);
        Assert.False(s.CompletedWithoutError);
    }

    [Theory]
    [InlineData(0, AtaSanitizeErrorReason.NotReported)]
    [InlineData(1, AtaSanitizeErrorReason.SanitizeUnsuccessful)]
    [InlineData(2, AtaSanitizeErrorReason.UnsupportedFeature)]
    [InlineData(3, AtaSanitizeErrorReason.SanitizeFrozen)]
    [InlineData(4, AtaSanitizeErrorReason.FreezeLockFailedAntifreeze)]
    [InlineData(9, AtaSanitizeErrorReason.Other)]
    public void AtaSanitizeStatus_AbortReason(int lbaLow, AtaSanitizeErrorReason reason)
    {
        var s = AtaSanitizeStatus.FromResult(SimulatedAtaDrive.Abort((ulong)lbaLow));
        Assert.True(s.CommandAborted);
        Assert.False(s.CommandSucceeded);
        Assert.False(s.CompletedWithoutError);
        Assert.Equal(reason, s.ErrorReason);
    }

    [Fact]
    public void AtaSanitizeStatus_IoctlFailure_IsNeitherSuccessNorAbort()
    {
        var s = AtaSanitizeStatus.FromResult(new AtaCommandResult { Win32Error = 50 });
        Assert.False(s.CommandSucceeded);
        Assert.False(s.CommandAborted);
        Assert.False(s.StatusBitsValid);
        var noRegisters = AtaSanitizeStatus.FromResult(new AtaCommandResult { Win32Error = 0, RegistersValid = false, Count = 0x8000, HighOrderValid = true });
        Assert.False(noRegisters.CommandSucceeded);
        Assert.False(noRegisters.CompletedWithoutError);
    }

    // ---- NVMe ------------------------------------------------------------------------------------------------

    [Fact]
    public void NvmeController_DecodesStringsAndFields()
    {
        var c = NvmeIdentifyController.Parse(NvmeData.Controller(oacs: 0x000A, sanicap: 0x5, fna: 0x0B, nn: 4));
        Assert.Equal(0x144D, c.VendorId);
        Assert.Equal("S5GXNX0T123456A", c.SerialNumber);
        Assert.Equal("Samsung SSD 980 PRO 1TB", c.ModelNumber);
        Assert.Equal("5B2QGXA7", c.FirmwareRevision);
        Assert.True(c.FormatNvmSupported);
        Assert.True(c.NamespaceManagementSupported);
        Assert.True(c.CryptoEraseSanitizeSupported);
        Assert.False(c.BlockEraseSanitizeSupported);
        Assert.True(c.OverwriteSanitizeSupported);
        Assert.True(c.SanitizeSupported);
        Assert.Equal(4u, c.NumberOfNamespaces);
        Assert.True(c.FormatAppliesToAllNamespaces);
        Assert.True(c.SecureEraseAppliesToAllNamespaces);
        Assert.False(c.CryptoEraseFormatSupported);
        Assert.False(c.FormatBroadcastNsidSupported); // FNA bit 3 SET = broadcast NSID NOT supported
        Assert.True(NvmeIdentifyController.Parse(NvmeData.Controller(fna: 0x04)).FormatBroadcastNsidSupported);
        Assert.True(c.IsPlausible);
        Assert.Throws<ArgumentException>(() => NvmeIdentifyController.Parse(new byte[4095]));
    }

    [Theory]
    [InlineData(0x0002, true)]
    [InlineData(0xFFFD, false)]
    public void NvmeController_OacsBit1_IsFormat(int oacs, bool format) =>
        Assert.Equal(format, NvmeIdentifyController.Parse(NvmeData.Controller(oacs: (ushort)oacs)).FormatNvmSupported);

    [Theory]
    [InlineData(0x1u, true, false, false)]
    [InlineData(0x2u, false, true, false)]
    [InlineData(0x4u, false, false, true)]
    [InlineData(0xE0000000u, false, false, false)]   // NDI / NODMMAS bits are not capabilities
    public void NvmeController_SanicapBits(uint sanicap, bool crypto, bool block, bool overwrite)
    {
        var c = NvmeIdentifyController.Parse(NvmeData.Controller(sanicap: sanicap));
        Assert.Equal(crypto, c.CryptoEraseSanitizeSupported);
        Assert.Equal(block, c.BlockEraseSanitizeSupported);
        Assert.Equal(overwrite, c.OverwriteSanitizeSupported);
        Assert.Equal(crypto || block || overwrite, c.SanitizeSupported);
    }

    [Theory]
    [InlineData(0x04, true)]
    [InlineData(0xFB, false)]
    public void NvmeController_FnaBit2_IsCryptoFormat(int fna, bool crypto) =>
        Assert.Equal(crypto, NvmeIdentifyController.Parse(NvmeData.Controller(fna: (byte)fna)).CryptoEraseFormatSupported);

    [Fact]
    public void NvmeController_ImplausibleData()
    {
        Assert.False(NvmeIdentifyController.Parse(new byte[4096]).IsPlausible);
        Assert.False(NvmeIdentifyController.Parse(NvmeData.Controller(nn: 0)).IsPlausible);
    }

    [Fact]
    public void NvmeNamespace_DecodesAndBuildsFormatCdw10()
    {
        var plain = NvmeIdentifyNamespace.Parse(NvmeData.Namespace(flbas: 0x01, lbads: 12, nsze: 12345));
        Assert.Equal(12345UL, plain.Nsze);
        Assert.Equal(1, plain.LbaFormatIndex);
        Assert.Equal(4096, plain.LogicalBlockSize);
        Assert.Equal(0x201u, plain.BuildFormatCdw10(1)); // user data erase, LBAF 1
        Assert.Equal(0x401u, plain.BuildFormatCdw10(2)); // crypto erase, LBAF 1

        // FLBAS bit 4 (extended LBA) → MSET bit 4; DPS type 2 → PI bits 7:5; DPS bit 3 → PIL bit 8.
        var pi = NvmeIdentifyNamespace.Parse(NvmeData.Namespace(flbas: 0x13, dps: 0x0A));
        Assert.True(pi.MetadataInExtendedLba);
        Assert.Equal(2, pi.ProtectionInfoType);
        Assert.True(pi.ProtectionInfoFirst);
        Assert.Equal(0x3u | 0x10u | (2u << 5) | 0x100u | 0x400u, pi.BuildFormatCdw10(2));
        Assert.Throws<ArgumentOutOfRangeException>(() => plain.BuildFormatCdw10(8));

        // NVMe 2.0 extended format index (FLBAS bits 6:5, or more than 16 formats): the current format cannot be
        // expressed without LBAFU, so no Format NVM CDW10 is ever built for such a namespace.
        Assert.False(plain.UsesExtendedLbaFormatIndex);
        var extended = NvmeIdentifyNamespace.Parse(NvmeData.Namespace(flbas: 0x21));
        Assert.True(extended.UsesExtendedLbaFormatIndex);
        Assert.Throws<InvalidOperationException>(() => extended.BuildFormatCdw10(1));
        var many = NvmeData.Namespace(flbas: 0x01);
        many[25] = 15; // NLBAF (zero based)
        many[82] = 4;  // NULBAF
        Assert.True(NvmeIdentifyNamespace.Parse(many).UsesExtendedLbaFormatIndex);
        many[82] = 0;
        Assert.False(NvmeIdentifyNamespace.Parse(many).UsesExtendedLbaFormatIndex);
        Assert.Throws<ArgumentException>(() => NvmeIdentifyNamespace.Parse(new byte[100]));

        var raw = NvmeData.Namespace();
        raw[32] = 0x80 | 37;
        var fpi = NvmeIdentifyNamespace.Parse(raw);
        Assert.True(fpi.FormatProgressSupported);
        Assert.Equal(37, fpi.FormatPercentRemaining);
    }

    [Theory]
    [InlineData(0, NvmeSanitizeState.NeverSanitized, false, false, false)]
    [InlineData(1, NvmeSanitizeState.Succeeded, true, false, false)]
    [InlineData(2, NvmeSanitizeState.InProgress, false, true, false)]
    [InlineData(3, NvmeSanitizeState.Failed, false, false, true)]
    [InlineData(4, NvmeSanitizeState.SucceededWithForcedDeallocation, true, false, false)]
    [InlineData(5, NvmeSanitizeState.Reserved, false, false, false)]
    [InlineData(7, NvmeSanitizeState.Reserved, false, false, false)]
    public void NvmeSanitizeLog_StatusValues(int sstat, NvmeSanitizeState state, bool success, bool inProgress, bool failed)
    {
        var log = NvmeSanitizeStatusLog.Parse(NvmeData.SanitizeLog((ushort)sstat));
        Assert.Equal(state, log.State);
        Assert.Equal(success, log.IsSuccess);
        Assert.Equal(inProgress, log.IsInProgress);
        Assert.Equal(failed, log.IsFailed);
    }

    [Fact]
    public void NvmeSanitizeLog_DecodesProgressPassesFlagsAndEstimates()
    {
        // SSTAT: status 2, completed passes 0b10101 (bits 7:3), global data erased (bit 8).
        ushort sstat = 2 | (0b10101 << 3) | 0x100;
        var log = NvmeSanitizeStatusLog.Parse(NvmeData.SanitizeLog(sstat, scdw10: 0x0000_0204, sprog: 0x4000, cryptoSeconds: 30, blockSeconds: 600));
        Assert.Equal(25.0, log.ProgressPercent);
        Assert.Equal(21, log.CompletedOverwritePasses);
        Assert.True(log.GlobalDataErased);
        Assert.Equal(4, log.SanitizeAction);
        Assert.Equal(0x204u, log.Scdw10);
        Assert.Equal(TimeSpan.FromSeconds(30), log.EstimatedCryptoEraseTime);
        Assert.Equal(TimeSpan.FromSeconds(600), log.EstimatedBlockEraseTime);
        Assert.Null(log.EstimatedOverwriteTime);

        // Status bits must not leak into the other fields: completed-passes bits alone are not a status.
        var passesOnly = NvmeSanitizeStatusLog.Parse(NvmeData.SanitizeLog(0x00F8));
        Assert.Equal(NvmeSanitizeState.NeverSanitized, passesOnly.State);
        Assert.False(passesOnly.GlobalDataErased);
        Assert.Null(NvmeSanitizeStatusLog.Parse(NvmeData.SanitizeLog(1)).ProgressPercent);
        Assert.Throws<ArgumentException>(() => NvmeSanitizeStatusLog.Parse(new byte[511]));
    }

    // ---- SAT -------------------------------------------------------------------------------------------------

    private static string Hex(byte[] bytes) => Convert.ToHexString(bytes);

    [Fact]
    public void Sat_BuildsIdentifyCdb()
    {
        var cdb = SatAtaPassThrough.BuildCdb(new AtaCommand { Command = 0xEC, Count = 1, Direction = DataDirection.In, DataInLength = 512 });
        Assert.Equal("85080E00000001000000000000" + "00EC00", Hex(cdb));
    }

    [Fact]
    public void Sat_BuildsNonDataAndDataOutCdbs()
    {
        var prepare = SatAtaPassThrough.BuildCdb(new AtaCommand { Command = 0xF3, Device = 0xA0 });
        Assert.Equal("85062C00000000000000000000A0F300", Hex(prepare));

        var setPassword = SatAtaPassThrough.BuildCdb(new AtaCommand
        {
            Command = 0xF1, Count = 1, Device = 0xA0, Direction = DataDirection.Out, DataOut = new byte[512],
        });
        Assert.Equal(0x0A, setPassword[1]); // PIO data-out
        Assert.Equal(0x26, setPassword[2]); // CK_COND, to device, 512-byte blocks, length in COUNT
        Assert.Equal(1, setPassword[6]);
        Assert.Equal(0xA0, setPassword[13]);
        Assert.Equal(0xF1, setPassword[14]);
    }

    [Fact]
    public void Sat_Builds48BitSanitizeCdb_WithAllHighOrderBytes()
    {
        var cdb = SatAtaPassThrough.BuildCdb(new AtaCommand
        {
            Command = 0xB4, Features = 0x1234, Count = 0x5678, Lba = 0xA1B2_C3D4_E5F6, Device = 0x40, Is48Bit = true,
        });
        Assert.Equal(16, cdb.Length);
        Assert.Equal(
            new byte[] { 0x85, 0x07, 0x2C, 0x12, 0x34, 0x56, 0x78, 0xC3, 0xF6, 0xB2, 0xE5, 0xA1, 0xD4, 0x40, 0xB4, 0x00 },
            cdb);

        // A 28-bit command must not leak high-order bytes.
        var narrow = SatAtaPassThrough.BuildCdb(new AtaCommand { Command = 0xF3, Features = 0x1234, Count = 0x5678, Lba = 0xA1B2_C3D4_E5F6 });
        Assert.Equal(new byte[] { 0x85, 0x06, 0x2C, 0x00, 0x34, 0x00, 0x78, 0x00, 0xF6, 0x00, 0xE5, 0x00, 0xD4, 0x00, 0xF3, 0x00 }, narrow);
    }

    private static byte[] DescriptorSense(byte error, byte status, ushort count, ulong lba, bool extend = true)
    {
        var s = new byte[22];
        s[0] = 0x72;
        s[1] = 0x01; // RECOVERED ERROR
        s[3] = 0x1D;
        s[7] = 14;
        s[8] = 0x09;
        s[9] = 0x0C;
        s[10] = (byte)(extend ? 1 : 0);
        s[11] = error;
        s[12] = (byte)(count >> 8);
        s[13] = (byte)count;
        s[14] = (byte)(lba >> 24);
        s[15] = (byte)lba;
        s[16] = (byte)(lba >> 32);
        s[17] = (byte)(lba >> 8);
        s[18] = (byte)(lba >> 40);
        s[19] = (byte)(lba >> 16);
        s[20] = 0x40;
        s[21] = status;
        return s;
    }

    [Fact]
    public void Sat_DecodesDescriptorSense_IncludingHighOrderBytes()
    {
        var scsi = new FakeScsi(_ => new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0x02, Sense = DescriptorSense(0, 0x50, 0x8000, 0x0000_0000_FFFF) });
        var sat = new SatAtaPassThrough(scsi);
        var result = sat.Execute(new AtaCommand { Command = 0xB4, Is48Bit = true });

        Assert.True(result.IsSuccess);
        Assert.True(result.HighOrderValid);
        Assert.Equal(0x8000, result.Count);
        Assert.Equal(0xFFFFUL, result.Lba);
        Assert.Equal(0x40, result.Device);
        Assert.True(AtaSanitizeStatus.FromResult(result).CompletedWithoutError);
        Assert.Equal(0x85, scsi.Commands[0].Cdb[0]);
        Assert.Equal(DataDirection.None, scsi.Commands[0].Direction);
        Assert.NotNull(sat.LastScsiResult);

        var wide = SatAtaPassThrough.Decode(new AtaCommand { Command = 0xB4, Is48Bit = true },
            new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0x02, Sense = DescriptorSense(0, 0x50, 0x1234, 0xA1B2_C3D4_E5F6) });
        Assert.Equal(0xA1B2_C3D4_E5F6UL, wide.Lba);
        Assert.Equal(0x1234, wide.Count);

        var notExtended = SatAtaPassThrough.Decode(new AtaCommand { Command = 0xF3 },
            new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0x02, Sense = DescriptorSense(0, 0x50, 0x8000, 0xA1B2_C3D4_E5F6, extend: false) });
        Assert.False(notExtended.HighOrderValid);
        Assert.Equal(0xD4E5F6UL, notExtended.Lba);
        Assert.Equal(0, notExtended.Count);
    }

    [Fact]
    public void Sat_DecodesAbortFromDescriptorSense()
    {
        var result = SatAtaPassThrough.Decode(new AtaCommand { Command = 0xF3 },
            new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0x02, Sense = DescriptorSense(0x04, 0x51, 0, 0) });
        Assert.True(result.RegistersValid);
        Assert.False(result.IsSuccess);
        Assert.Equal(0x04, result.Error);
        Assert.Equal(0x51, result.Status);
    }

    [Fact]
    public void Sat_DecodesFixedSense_WithoutHighOrderBytes()
    {
        var sense = new byte[18];
        sense[0] = 0x70;
        sense[2] = 0x01;
        sense[3] = 0x00; // error
        sense[4] = 0x50; // status
        sense[5] = 0xA0; // device
        sense[6] = 0x07; // count
        sense[9] = 0x11;
        sense[10] = 0x22;
        sense[11] = 0x33;
        sense[12] = 0x00;
        sense[13] = 0x1D;
        var result = SatAtaPassThrough.Decode(new AtaCommand { Command = 0xF3 }, new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0x02, Sense = sense });
        Assert.True(result.IsSuccess);
        Assert.False(result.HighOrderValid);
        Assert.Equal(0x332211UL, result.Lba);
        Assert.Equal(7, result.Count);

        sense[13] = 0x00; // not "ATA pass-through information available"
        var other = SatAtaPassThrough.Decode(new AtaCommand { Command = 0xF3 }, new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0x02, Sense = sense });
        Assert.False(other.RegistersValid);
        Assert.False(other.IsSuccess);
    }

    [Fact]
    public void Sat_NeverInventsSuccess()
    {
        var command = new AtaCommand { Command = 0xF4, Count = 1, Direction = DataDirection.Out, DataOut = new byte[512] };
        // GOOD without sense: the bridge ignored CK_COND; outcome unknown.
        var good = SatAtaPassThrough.Decode(command, new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0 });
        Assert.Equal(0, good.Win32Error);
        Assert.False(good.RegistersValid);
        Assert.False(good.IsSuccess);
        // Win32 failure is passed through.
        Assert.Equal(50, SatAtaPassThrough.Decode(command, new ScsiCommandResult { Win32Error = 50 }).Win32Error);
        // CHECK CONDITION with ILLEGAL REQUEST (no ATA descriptor).
        var illegal = SatAtaPassThrough.Decode(command, new ScsiCommandResult
        {
            Win32Error = 0, ScsiStatus = 2, Sense = [0x70, 0, 0x05, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0x20, 0x00, 0, 0, 0, 0],
        });
        Assert.False(illegal.IsSuccess);
        // BUSY status.
        Assert.Equal(1117, SatAtaPassThrough.Decode(command, new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0x08 }).Win32Error);
        // Truncated / garbage sense.
        Assert.False(SatAtaPassThrough.Decode(command, new ScsiCommandResult { Win32Error = 0, ScsiStatus = 2, Sense = [0x72, 0, 0] }).RegistersValid);
    }

    [Fact]
    public void Sat_DataIn_SucceedsOnlyWithGoodStatusAndFullData()
    {
        var identify = new AtaCommand { Command = 0xEC, Count = 1, Direction = DataDirection.In, DataInLength = 512 };
        var ok = SatAtaPassThrough.Decode(identify, new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0, DataIn = new byte[512] });
        Assert.Equal(0, ok.Win32Error);
        Assert.Equal(512, ok.DataIn.Length);

        var shortData = SatAtaPassThrough.Decode(identify, new ScsiCommandResult { Win32Error = 0, ScsiStatus = 0, DataIn = new byte[100] });
        Assert.NotEqual(0, shortData.Win32Error);
        Assert.Empty(shortData.DataIn);

        var check = SatAtaPassThrough.Decode(identify, new ScsiCommandResult { Win32Error = 0, ScsiStatus = 2, DataIn = new byte[512] });
        Assert.NotEqual(0, check.Win32Error);
        Assert.Empty(check.DataIn);
    }

    [Fact]
    public void Sat_ValidatesArguments()
    {
        var sat = new SatAtaPassThrough(FakeScsi.Unsupported());
        Assert.Throws<ArgumentException>(() => sat.Execute(new AtaCommand { Command = 0xF1, Direction = DataDirection.Out }));
        Assert.Throws<ArgumentException>(() => sat.Execute(new AtaCommand { Command = 0xEC, Direction = DataDirection.In, DataInLength = 100 }));
        Assert.Throws<ArgumentNullException>(() => new SatAtaPassThrough(null!));
    }
}
