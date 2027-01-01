using System.Text;
using SecureErase.Core;

namespace SecureErase.Cli;

/// <summary>CLI entry point: sets up UTF-8 console I/O and hands over to <see cref="CliApp"/>.</summary>
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        try
        {
            Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
            // UTF-16 input makes .NET read the console with ReadConsoleW. With a UTF-8 input code page it uses
            // ReadFile instead, and the legacy console host (Windows 10, WinPE) then returns NUL for every non-ASCII
            // character, which breaks Hangul report paths and the "예" answer.
            if (!Console.IsInputRedirected) Console.InputEncoding = Encoding.Unicode;
        }
        catch (IOException)
        {
            // No console attached (fully redirected): the streams are already byte streams; nothing to configure.
        }

        var app = new CliApp(SecureEraseServiceFactory.CreateForCurrentPlatform, new SystemConsole());
        return await app.RunAsync(args).ConfigureAwait(false);
    }
}
