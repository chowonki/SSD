using System.Text;

namespace SecureErase.Cli;

/// <summary>Color intent of a piece of console output.</summary>
public enum ConsoleTone
{
    Normal = 0,
    Danger,
    Warning,
    Success,
    Dim,
}

/// <summary>The console as seen by the CLI. Abstracted so the whole front end can be driven by tests.</summary>
public interface IConsole
{
    /// <summary>Writes to standard output in the given tone (no newline).</summary>
    void Write(string text, ConsoleTone tone = ConsoleTone.Normal);

    /// <summary>Writes a line to standard output in the given tone.</summary>
    void WriteLine(string text = "", ConsoleTone tone = ConsoleTone.Normal);

    /// <summary>Writes a line to standard error.</summary>
    void WriteErrorLine(string text);

    /// <summary>Reads one line from standard input; null at end of input.</summary>
    string? ReadLine();

    /// <summary>True when standard input is a keyboard (prompts are possible).</summary>
    bool IsInputInteractive { get; }

    /// <summary>True when standard output is a console window (carriage-return progress is possible).</summary>
    bool IsOutputInteractive { get; }

    /// <summary>Console width in columns (a sane default when unknown).</summary>
    int Width { get; }

    /// <summary>Routes Ctrl+C / Ctrl+Break to <paramref name="handler"/> (the process is NOT terminated) until the
    /// returned object is disposed.</summary>
    IDisposable CaptureCancelKey(Action handler);
}

/// <summary><see cref="IConsole"/> over <see cref="System.Console"/>.</summary>
public sealed class SystemConsole : IConsole
{
    private readonly object _gate = new();

    public void Write(string text, ConsoleTone tone = ConsoleTone.Normal)
    {
        lock (_gate)
        {
            if (tone == ConsoleTone.Normal || Console.IsOutputRedirected)
            {
                Console.Out.Write(text);
                return;
            }
            var previous = Console.ForegroundColor;
            try
            {
                Console.ForegroundColor = tone switch
                {
                    ConsoleTone.Danger => ConsoleColor.Red,
                    ConsoleTone.Warning => ConsoleColor.Yellow,
                    ConsoleTone.Success => ConsoleColor.Green,
                    ConsoleTone.Dim => ConsoleColor.DarkGray,
                    _ => previous,
                };
                Console.Out.Write(text);
            }
            finally
            {
                Console.ForegroundColor = previous;
            }
        }
    }

    public void WriteLine(string text = "", ConsoleTone tone = ConsoleTone.Normal) => Write(text + Environment.NewLine, tone);

    public void WriteErrorLine(string text)
    {
        lock (_gate)
        {
            if (Console.IsErrorRedirected)
            {
                Console.Error.WriteLine(text);
                return;
            }
            var previous = Console.ForegroundColor;
            try
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.Error.WriteLine(text);
            }
            finally
            {
                Console.ForegroundColor = previous;
            }
        }
    }

    public string? ReadLine() => Console.In.ReadLine();

    public bool IsInputInteractive => !Console.IsInputRedirected;

    public bool IsOutputInteractive => !Console.IsOutputRedirected;

    public int Width
    {
        get
        {
            try
            {
                int width = Console.IsOutputRedirected ? 0 : Console.WindowWidth;
                return width >= 40 ? width : 100;
            }
            catch (IOException)
            {
                return 100;
            }
        }
    }

    public IDisposable CaptureCancelKey(Action handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ConsoleCancelEventHandler wrapper = (_, e) =>
        {
            e.Cancel = true; // never let Ctrl+C kill the process in the middle of an erase
            try { handler(); }
            catch (Exception) { /* a failing message must not take the process down mid-erase */ }
        };
        Console.CancelKeyPress += wrapper;
        return new Unsubscriber(() => Console.CancelKeyPress -= wrapper);
    }

    private sealed class Unsubscriber(Action dispose) : IDisposable
    {
        private Action? _dispose = dispose;
        public void Dispose() => Interlocked.Exchange(ref _dispose, null)?.Invoke();
    }
}

/// <summary>Column-width aware text helpers (Hangul and other East Asian wide characters occupy two console cells).</summary>
public static class TextLayout
{
    /// <summary>Number of console cells <paramref name="text"/> occupies.</summary>
    public static int DisplayWidth(string? text)
    {
        if (string.IsNullOrEmpty(text)) return 0;
        int width = 0;
        foreach (Rune rune in text.EnumerateRunes()) width += RuneWidth(rune);
        return width;
    }

    private static int RuneWidth(Rune rune)
    {
        int v = rune.Value;
        if (v < 0x20 || (v >= 0x7F && v < 0xA0)) return 0;
        bool wide =
            (v >= 0x1100 && v <= 0x115F) || (v >= 0x2E80 && v <= 0xA4CF) || (v >= 0xAC00 && v <= 0xD7A3) ||
            (v >= 0xF900 && v <= 0xFAFF) || (v >= 0xFE30 && v <= 0xFE4F) || (v >= 0xFF00 && v <= 0xFF60) ||
            (v >= 0xFFE0 && v <= 0xFFE6) || (v >= 0x1F300 && v <= 0x1FAFF) || (v >= 0x20000 && v <= 0x3FFFD);
        return wide ? 2 : 1;
    }

    /// <summary>Pads with spaces on the right up to <paramref name="width"/> cells (never truncates).</summary>
    public static string PadRight(string? text, int width)
    {
        text ??= "";
        int pad = width - DisplayWidth(text);
        return pad > 0 ? text + new string(' ', pad) : text;
    }

    /// <summary>Pads with spaces on the left up to <paramref name="width"/> cells (never truncates).</summary>
    public static string PadLeft(string? text, int width)
    {
        text ??= "";
        int pad = width - DisplayWidth(text);
        return pad > 0 ? new string(' ', pad) + text : text;
    }

    /// <summary>Cuts <paramref name="text"/> so that it occupies at most <paramref name="width"/> cells; a cut text ends in "..".</summary>
    public static string Truncate(string? text, int width)
    {
        text ??= "";
        if (width <= 0) return "";
        if (DisplayWidth(text) <= width) return text;
        int budget = Math.Max(0, width - 2);
        var sb = new StringBuilder();
        int used = 0;
        foreach (Rune rune in text.EnumerateRunes())
        {
            int w = RuneWidth(rune);
            if (used + w > budget) break;
            sb.Append(rune.ToString());
            used += w;
        }
        return width >= 2 ? sb.Append("..").ToString() : sb.ToString();
    }

    /// <summary>Word-wraps <paramref name="text"/> to lines of at most <paramref name="width"/> cells.</summary>
    public static IReadOnlyList<string> Wrap(string? text, int width)
    {
        var lines = new List<string>();
        width = Math.Max(8, width);
        foreach (string paragraph in (text ?? "").Replace("\r", "").Split('\n'))
        {
            var line = new StringBuilder();
            int used = 0;
            foreach (string word in paragraph.Split(' '))
            {
                int w = DisplayWidth(word);
                if (used > 0 && used + 1 + w > width)
                {
                    lines.Add(line.ToString());
                    line.Clear();
                    used = 0;
                }
                if (used > 0)
                {
                    line.Append(' ');
                    used++;
                }
                if (w <= width)
                {
                    line.Append(word);
                    used += w;
                    continue;
                }
                // A single word longer than the line: hard-break it.
                foreach (Rune rune in word.EnumerateRunes())
                {
                    int rw = RuneWidth(rune);
                    if (used + rw > width)
                    {
                        lines.Add(line.ToString());
                        line.Clear();
                        used = 0;
                    }
                    line.Append(rune.ToString());
                    used += rw;
                }
            }
            lines.Add(line.ToString());
        }
        return lines;
    }

    /// <summary>Renders an ASCII-bordered box around <paramref name="lines"/> (wrapped to <paramref name="totalWidth"/> cells).
    /// ASCII borders are used on purpose: box-drawing characters have ambiguous width in Korean consoles.</summary>
    public static IReadOnlyList<string> Box(IEnumerable<string> lines, int totalWidth)
    {
        int inner = Math.Max(20, totalWidth - 4);
        var wrapped = lines.SelectMany(l => Wrap(l, inner)).ToList();
        string border = "+" + new string('-', inner + 2) + "+";
        var result = new List<string> { border };
        result.AddRange(wrapped.Select(l => "| " + PadRight(l, inner) + " |"));
        result.Add(border);
        return result;
    }

    /// <summary>Renders a left-aligned table; the last column is not padded.</summary>
    public static IReadOnlyList<string> Table(IReadOnlyList<string> header, IReadOnlyList<IReadOnlyList<string>> rows)
    {
        int columns = header.Count;
        var widths = new int[columns];
        for (int c = 0; c < columns; c++)
            widths[c] = Math.Max(DisplayWidth(header[c]), rows.Count == 0 ? 0 : rows.Max(r => DisplayWidth(r[c])));

        string Render(IReadOnlyList<string> cells) =>
            string.Join("  ", cells.Select((cell, c) => c == columns - 1 ? cell : PadRight(cell, widths[c]))).TrimEnd();

        var result = new List<string> { Render(header), string.Join("  ", widths.Select(w => new string('-', w))) };
        result.AddRange(rows.Select(Render));
        return result;
    }
}
