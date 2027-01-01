using SecureErase.Core;

namespace SecureErase.Gui;

/// <summary>GUI entry point.</summary>
internal static class Program
{
    private static int _showingError;

    [STAThread]
    private static int Main()
    {
        // Show errors instead of dying silently. An erase may be running, so the process is kept alive.
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => ShowUnhandled(e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            ShowUnhandled(e.ExceptionObject as Exception ?? new InvalidOperationException(e.ExceptionObject?.ToString()));
        TaskScheduler.UnobservedTaskException += (_, e) => e.SetObserved();

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try
        {
            Application.SetDefaultFont(new Font("Malgun Gothic", 9F));
        }
        catch (ArgumentException)
        {
            // Font not installed: keep the system default.
        }

        if (!OperatingSystem.IsWindows())
        {
            Ui.Error(null, Strings.WindowsOnly);
            return 1;
        }

        Mutex? mutex = null;
        bool createdNew;
        try
        {
            mutex = new Mutex(initiallyOwned: true, @"Global\SecureErase.Gui.SingleInstance", out createdNew);
        }
        catch (UnauthorizedAccessException)
        {
            // The mutex exists and belongs to another user's instance.
            createdNew = false;
        }
        using var mutexGuard = mutex;
        if (!createdNew)
        {
            Ui.Warn(null, UiText.AlreadyRunning);
            return 1;
        }

        ISecureEraseService service;
        try
        {
            service = SecureEraseServiceFactory.CreateForCurrentPlatform();
            if (!service.Environment.IsElevated)
            {
                Ui.Error(null, Strings.NotElevated);
                return 1;
            }
        }
        catch (PlatformNotSupportedException)
        {
            Ui.Error(null, Strings.WindowsOnly);
            return 1;
        }
        catch (Exception ex) when (ex is NotImplementedException or SecureEraseException)
        {
            Ui.Error(null, UiText.StartupFailed(Ui.Describe(ex)));
            return 1;
        }

        Application.Run(new MainForm(service));
        return 0;
    }

    private static void ShowUnhandled(Exception ex)
    {
        // Avoid a cascade of message boxes when the same failure repeats (e.g. in a paint or timer handler).
        if (Interlocked.Exchange(ref _showingError, 1) != 0) return;
        try
        {
            MessageBox.Show(UiText.UnhandledError(ex.ToString()), Strings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        catch
        {
            // Nothing more can be done.
        }
        finally
        {
            Interlocked.Exchange(ref _showingError, 0);
        }
    }
}
