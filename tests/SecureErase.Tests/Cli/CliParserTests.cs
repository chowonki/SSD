using SecureErase.Cli;
using SecureErase.Core;

namespace SecureErase.Tests.Cli;

public class CliParserTests
{
    private static CliOptions Ok(params string[] args)
    {
        var result = CliParser.Parse(args);
        Assert.True(result.IsValid, result.Error);
        return result.Options!;
    }

    private static string Fail(params string[] args)
    {
        var result = CliParser.Parse(args);
        Assert.False(result.IsValid);
        Assert.Null(result.Options);
        Assert.False(string.IsNullOrWhiteSpace(result.Error));
        return result.Error!;
    }

    [Fact]
    public void NoArguments_IsMenu() => Assert.Equal(CliCommandKind.Menu, Ok().Command);

    [Theory]
    [InlineData("help")]
    [InlineData("--help")]
    [InlineData("-h")]
    [InlineData("/?")]
    [InlineData("HELP")]
    public void HelpForms(string arg) => Assert.Equal(CliCommandKind.Help, Ok(arg).Command);

    [Fact]
    public void HelpAfterCommand_IsHelp_NotErase() =>
        Assert.Equal(CliCommandKind.Help, Ok("erase", "1", "--method", "overwrite", "--help").Command);

    [Theory]
    [InlineData("version")]
    [InlineData("--version")]
    public void VersionForms(string arg) => Assert.Equal(CliCommandKind.Version, Ok(arg).Command);

    [Fact]
    public void UnknownCommand_Fails() => Assert.Contains("format", Fail("format", "1"));

    [Fact]
    public void List_Plain_And_Json()
    {
        Assert.False(Ok("list").Json);
        Assert.True(Ok("list", "--json").Json);
        Assert.True(Ok("LIST", "--JSON").Json);
    }

    [Fact]
    public void List_RejectsPositionalsAndForeignOptions()
    {
        Fail("list", "1");
        Fail("list", "--yes");
        Fail("list", "--json=true");
        Fail("list", "--json", "--json");
        Fail("list", "--bogus");
    }

    [Theory]
    [InlineData("0", 0)]
    [InlineData("1", 1)]
    [InlineData("12", 12)]
    [InlineData("disk3", 3)]
    [InlineData("PhysicalDrive2", 2)]
    [InlineData("physicaldrive2", 2)]
    [InlineData(@"\\.\PhysicalDrive7", 7)]
    public void Info_DiskForms(string text, int expected)
    {
        var options = Ok("info", text);
        Assert.Equal(CliCommandKind.Info, options.Command);
        Assert.Equal(expected, options.DiskIndex);
    }

    [Theory]
    [InlineData("C:")]
    [InlineData("D:\\")]
    [InlineData("-1")]
    [InlineData("1.5")]
    [InlineData("one")]
    [InlineData("PhysicalDrive")]
    [InlineData("99999")]
    [InlineData("１")] // full-width digit
    public void Info_RejectsInvalidDisk(string text) => Fail("info", text);

    [Fact]
    public void Info_RequiresExactlyOneDisk_AndNoOptions()
    {
        Fail("info");
        Fail("info", "1", "2");
        Fail("info", "1", "--json");
        Fail("info", "1", "--method", "auto");
    }

    [Fact]
    public void Erase_RequiresDiskAndMethod()
    {
        Fail("erase");
        Fail("erase", "--method", "auto");
        Assert.Contains("--method", Fail("erase", "1"));
        Fail("erase", "1", "--method");
        Fail("erase", "1", "--method", "--dry-run");
        Fail("erase", "1", "--method=");
    }

    [Fact]
    public void Erase_EveryMethodIdParses()
    {
        foreach (var method in Enum.GetValues<EraseMethod>())
        {
            var options = Ok("erase", "1", "--method", method.GetId());
            Assert.Equal(CliCommandKind.Erase, options.Command);
            Assert.Equal(method, options.Method);
            Assert.Equal(1, options.DiskIndex);
        }
        Assert.Equal(EraseMethod.NvmeSanitizeCryptoErase, Ok("erase", "1", "--method=NVME-Sanitize-Crypto").Method);
        Assert.Contains("secure", Fail("erase", "1", "--method", "secure"));
    }

    [Fact]
    public void Erase_Defaults_AreConservative()
    {
        var options = Ok("erase", "3", "--method", "auto");
        Assert.False(options.AllowFallbackOverwrite);
        Assert.False(options.Yes);
        Assert.Null(options.Confirm);
        Assert.False(options.DryRun);
        Assert.False(options.NoTrim);
        Assert.False(options.ForceDismount);
        Assert.Null(options.Passes);
        Assert.Null(options.Verify);
        Assert.Null(options.ReportPath);
    }

    [Fact]
    public void Erase_AllOptions_AnyOrder()
    {
        var options = Ok("erase", "--report", @"D:\r.json", "--yes", "--verify=full", "--passes", "random,ones,zeros", "--no-trim",
            "--confirm", "ERASE-ABC12345", "2", "--method", "overwrite", "--force-dismount", "--dry-run");
        Assert.Equal(2, options.DiskIndex);
        Assert.Equal(EraseMethod.Overwrite, options.Method);
        Assert.Equal([OverwritePattern.Random, OverwritePattern.Ones, OverwritePattern.Zeros], options.Passes);
        Assert.Equal(VerifyMode.Full, options.Verify);
        Assert.True(options.NoTrim);
        Assert.True(options.Yes);
        Assert.Equal("ERASE-ABC12345", options.Confirm);
        Assert.Equal(@"D:\r.json", options.ReportPath);
        Assert.True(options.ForceDismount);
        Assert.True(options.DryRun);
    }

    [Fact]
    public void Erase_YesAndConfirm_MustComeTogether()
    {
        Assert.Contains("--confirm", Fail("erase", "1", "--method", "overwrite", "--yes"));
        Assert.Contains("--yes", Fail("erase", "1", "--method", "overwrite", "--confirm", "ERASE-X"));
        Fail("erase", "1", "--method", "overwrite", "--yes", "--confirm");
        Fail("erase", "1", "--method", "overwrite", "--yes", "--confirm", " ");
        Fail("erase", "1", "--method", "overwrite", "--yes=true", "--confirm", "ERASE-X");
    }

    [Fact]
    public void Erase_ConfirmPhraseIsKeptCaseSensitive()
    {
        var options = Ok("erase", "1", "--method", "overwrite", "--yes", "--confirm", "erase-abc");
        Assert.Equal("erase-abc", options.Confirm);
    }

    [Fact]
    public void Erase_FallbackOnlyWithAuto()
    {
        Assert.True(Ok("erase", "1", "--method", "auto", "--allow-fallback-overwrite").AllowFallbackOverwrite);
        Fail("erase", "1", "--method", "overwrite", "--allow-fallback-overwrite");
        Fail("erase", "1", "--method", "ata-security", "--allow-fallback-overwrite");
    }

    [Fact]
    public void Erase_OverwriteOptions_OnlyWhereTheyApply()
    {
        Ok("erase", "1", "--method", "overwrite", "--passes", "random", "--no-trim");
        Ok("erase", "1", "--method", "auto", "--allow-fallback-overwrite", "--passes", "random", "--no-trim");
        Fail("erase", "1", "--method", "auto", "--passes", "random");
        Fail("erase", "1", "--method", "auto", "--no-trim");
        Fail("erase", "1", "--method", "nvme-sanitize-block", "--passes", "zeros");
        Fail("erase", "1", "--method", "reinitialize", "--no-trim");
        // --verify applies to firmware methods too (post-erase read-back).
        Assert.Equal(VerifyMode.None, Ok("erase", "1", "--method", "nvme-sanitize-block", "--verify", "none").Verify);
    }

    [Fact]
    public void Erase_RejectsDuplicatesUnknownsAndExtraPositionals()
    {
        Fail("erase", "1", "--method", "auto", "--method", "overwrite");
        Fail("erase", "1", "--method", "auto", "--dry-run", "--dry-run");
        Fail("erase", "1", "--method", "auto", "--force");
        Fail("erase", "1", "--method", "auto", "-y");
        Fail("erase", "1", "2", "--method", "auto");
        Fail("erase", "1", "--method", "auto", "--json");
        Fail("erase", "1", "--method", "auto", "--verify", "quick");
        Fail("erase", "1", "--method", "auto", "--report", "");
    }

    [Theory]
    [InlineData("zeros", new[] { OverwritePattern.Zeros })]
    [InlineData("ZEROS , Random", new[] { OverwritePattern.Zeros, OverwritePattern.Random })]
    [InlineData("random*2,zeros", new[] { OverwritePattern.Random, OverwritePattern.Random, OverwritePattern.Zeros })]
    [InlineData("ones", new[] { OverwritePattern.Ones })]
    public void Passes_Valid(string text, OverwritePattern[] expected)
    {
        Assert.True(CliParser.TryParsePasses(text, out var passes, out string? error), error);
        Assert.Equal(expected, passes);
    }

    [Theory]
    [InlineData("")]
    [InlineData("zeros,")]
    [InlineData(",zeros")]
    [InlineData("3")]
    [InlineData("dod")]
    [InlineData("random*0")]
    [InlineData("random*")]
    [InlineData("random*-1")]
    [InlineData("random*x")]
    [InlineData("random*36")]
    [InlineData("random*20,zeros*16")]
    public void Passes_Invalid(string text)
    {
        Assert.False(CliParser.TryParsePasses(text, out var passes, out string? error));
        Assert.Null(passes);
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void Passes_MaxIsAccepted()
    {
        Assert.True(CliParser.TryParsePasses($"random*{OverwriteOptions.MaxPasses}", out var passes, out _));
        Assert.Equal(OverwriteOptions.MaxPasses, passes!.Count);
    }

    [Fact]
    public void BuildRequest_MapsOptionsOntoTheCoreRequest()
    {
        var disk = TestDisks.Disk(1 << 20, index: 4);
        var request = Ok("erase", "4", "--method", "overwrite", "--passes", "random,zeros", "--verify", "full", "--no-trim", "--force-dismount")
            .BuildRequest(disk, "TOKEN");
        Assert.Equal(4, request.DiskIndex);
        Assert.Equal(disk.Identity, request.ExpectedIdentity);
        Assert.Equal(EraseMethod.Overwrite, request.Method);
        Assert.Equal("TOKEN", request.ConfirmationToken);
        Assert.Equal([OverwritePattern.Random, OverwritePattern.Zeros], request.Overwrite.Passes);
        Assert.Equal(VerifyMode.Full, request.Overwrite.Verify);
        Assert.Equal(VerifyMode.Full, request.FirmwareVerify);
        Assert.False(request.Overwrite.TrimAfter);
        Assert.True(request.ForceDismount);
        Assert.False(request.AllowOverwriteFallback);
    }

    [Fact]
    public void BuildRequest_Auto_FallbackIsOffUnlessAllowed()
    {
        var disk = TestDisks.Disk(1 << 20);
        var plain = Ok("erase", "1", "--method", "auto").BuildRequest(disk, "");
        Assert.False(plain.AllowOverwriteFallback);
        Assert.False(plain.ForceDismount);
        Assert.True(plain.Overwrite.TrimAfter);
        Assert.Equal(VerifyMode.Sample, plain.Overwrite.Verify);
        Assert.Equal(VerifyMode.Sample, plain.FirmwareVerify);
        Assert.Equal([OverwritePattern.Zeros], plain.Overwrite.Passes);

        Assert.True(Ok("erase", "1", "--method", "auto", "--allow-fallback-overwrite").BuildRequest(disk, "").AllowOverwriteFallback);
    }
}
