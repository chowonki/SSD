using SecureErase.Cli;
using SecureErase.Core;

namespace SecureErase.Tests.Cli;

public class CliRenderingTests
{
    [Theory]
    [InlineData("", 0)]
    [InlineData("abc", 3)]
    [InlineData("디스크", 6)]
    [InlineData("디스크 1", 8)]
    [InlineData("ＡＢ", 4)]
    public void DisplayWidth_CountsHangulAsTwoCells(string text, int expected) =>
        Assert.Equal(expected, TextLayout.DisplayWidth(text));

    [Fact]
    public void Pad_And_Truncate_UseDisplayWidth()
    {
        Assert.Equal("용량  ", TextLayout.PadRight("용량", 6));
        Assert.Equal("  용량", TextLayout.PadLeft("용량", 6));
        Assert.Equal("용량", TextLayout.PadRight("용량", 2));
        Assert.Equal("abcdef", TextLayout.Truncate("abcdef", 6));
        Assert.Equal("abc..", TextLayout.Truncate("abcdefg", 5));
        Assert.True(TextLayout.DisplayWidth(TextLayout.Truncate("디스크디스크디스크", 7)) <= 7);
        Assert.Equal("", TextLayout.Truncate("abc", 0));
    }

    [Fact]
    public void Box_AllLinesHaveTheSameDisplayWidth_AndLongLinesWrap()
    {
        var box = TextLayout.Box(["경고: 아래 디스크의 모든 데이터가 영구적으로 삭제됩니다. " + new string('x', 90), "short", ""], 60);
        Assert.True(box.Count > 5);
        Assert.All(box, line => Assert.Equal(60, TextLayout.DisplayWidth(line)));
        Assert.StartsWith("+-", box[0]);
        Assert.StartsWith("+-", box[^1]);
        Assert.All(box.Skip(1).SkipLast(1), line => { Assert.StartsWith("| ", line); Assert.EndsWith(" |", line); });
    }

    [Fact]
    public void Table_AlignsColumnsByDisplayWidth()
    {
        var lines = TextLayout.Table(["번호", "모델", "비고"], [["1", "삼성 SSD", "a"], ["10", "WD", "보호됨"]]);
        Assert.Equal(4, lines.Count);
        int Column(string line, string cell) => TextLayout.DisplayWidth(line[..line.IndexOf(cell, StringComparison.Ordinal)]);
        Assert.Equal(Column(lines[2], "삼성"), Column(lines[3], "WD"));
        Assert.Equal(Column(lines[2], "a"), Column(lines[3], "보호됨"));
        Assert.Equal(Column(lines[0], "비고"), Column(lines[3], "보호됨"));
    }

    [Fact]
    public void ProgressLine_Determinate_ShowsPercentSpeedEtaAndPass()
    {
        string line = ProgressRenderer.FormatLine(new EraseProgress
        {
            Stage = EraseStage.Overwriting,
            Method = EraseMethod.Overwrite,
            PassNumber = 2,
            PassCount = 3,
            BytesDone = 512L << 20,
            BytesTotal = 1024L << 20,
            Percent = 50,
            OverallPercent = 41.66,
            BytesPerSecond = 100 << 20,
            EstimatedRemaining = TimeSpan.FromSeconds(200),
        }, TimeSpan.FromSeconds(65), '|');

        Assert.Contains(Strings.StageName(EraseStage.Overwriting), line);
        Assert.Contains("2/3", line);
        Assert.Contains("50.0%", line);
        Assert.Contains("41.7%", line);
        Assert.Contains("100.0 MB/s", line);
        Assert.Contains(Strings.FormatDuration(TimeSpan.FromSeconds(200)), line);
        Assert.Contains(Strings.FormatDuration(TimeSpan.FromSeconds(65)), line);
        Assert.DoesNotContain("\n", line);
    }

    [Fact]
    public void ProgressLine_Indeterminate_HasNoPercent()
    {
        string line = ProgressRenderer.FormatLine(
            new EraseProgress { Stage = EraseStage.FirmwareErasing, Method = EraseMethod.AtaSecurityErase, PassNumber = 1, PassCount = 1 },
            TimeSpan.FromMinutes(3), null);
        Assert.DoesNotContain("%", line);
        Assert.Contains(CliStrings.ProgressIndeterminate, line);
        Assert.Contains(EraseMethod.AtaSecurityErase.GetDisplayName(), line);
    }

    [Fact]
    public void Renderer_Interactive_RewritesOneLine_AndClearsItAtTheEnd()
    {
        var console = new TestConsole { IsOutputInteractive = true, Width = 80 };
        using var renderer = new ProgressRenderer(console, startTimer: false);
        Assert.Null(renderer.CurrentStage);

        renderer.Report(new EraseProgress { Stage = EraseStage.Overwriting, Method = EraseMethod.Overwrite, PassNumber = 1, PassCount = 1, Percent = 12.5, BytesDone = 1, BytesTotal = 8 });
        Assert.Equal(EraseStage.Overwriting, renderer.CurrentStage);
        renderer.Report(new EraseProgress { Stage = EraseStage.Verifying, Method = EraseMethod.Overwrite, Percent = 99 });
        renderer.WriteMessage("알림");
        renderer.Report(new EraseProgress { Stage = EraseStage.Completed });
        renderer.Report(new EraseProgress { Stage = EraseStage.Overwriting, Percent = 1 }); // ignored after the terminal report

        string output = console.Out;
        Assert.Contains("12.5%", output);
        Assert.Contains("99.0%", output);
        Assert.Contains("알림\n", output);
        Assert.Equal(1, output.Split('\n').Length - 1); // only the message line ends in a newline
        Assert.EndsWith("\r", output); // the live line was wiped
        Assert.DoesNotContain("1.0%", output.Replace("99.0%", ""));
        foreach (string segment in output.Split('\r', '\n')) Assert.True(TextLayout.DisplayWidth(segment) <= 79);
    }

    [Fact]
    public void Renderer_DeferredMode_ReportNeverTouchesTheConsole_TheTimerThreadDraws()
    {
        // Live console: the engine's Report must not write (a console write blocks while the user selects text).
        var console = new TestConsole { IsOutputInteractive = true, Width = 80 };
        using var renderer = new ProgressRenderer(console, startTimer: false, deferDrawing: true);

        renderer.Report(new EraseProgress { Stage = EraseStage.Overwriting, Method = EraseMethod.Overwrite, Percent = 12.5 });
        renderer.Report(new EraseProgress { Stage = EraseStage.Overwriting, Method = EraseMethod.Overwrite, Percent = 40 });
        Assert.Equal("", console.Out);
        Assert.Equal(EraseStage.Overwriting, renderer.CurrentStage); // the Ctrl+C handler still sees the stage at once

        renderer.Tick();
        Assert.Contains("40.0%", console.Out); // only the latest snapshot is drawn
        Assert.DoesNotContain("12.5%", console.Out);

        renderer.Report(new EraseProgress { Stage = EraseStage.Verifying, Method = EraseMethod.Overwrite, Percent = 99 });
        renderer.WriteMessage("알림"); // a message first brings the line up to date
        Assert.Contains("99.0%", console.Out);

        renderer.Report(new EraseProgress { Stage = EraseStage.Completed });
        renderer.Report(new EraseProgress { Stage = EraseStage.Overwriting, Percent = 1 }); // ignored after the terminal report
        renderer.Finish();
        renderer.Tick();
        Assert.EndsWith("\r", console.Out); // the live line was wiped
        Assert.DoesNotContain(" 1.0%", console.Out);
    }

    [Fact]
    public void Renderer_RedirectedOutput_IsNeverDeferred()
    {
        var console = new TestConsole { IsOutputInteractive = false };
        using var renderer = new ProgressRenderer(console, startTimer: true);
        renderer.Report(new EraseProgress { Stage = EraseStage.Overwriting, Method = EraseMethod.Overwrite, Percent = 12.5 });
        Assert.Contains("12.5%", console.Out);
    }
}
