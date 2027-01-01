using System.Runtime.InteropServices;

namespace SecureErase.Core;

/// <summary>
/// Keeps the PC from entering idle sleep while an erase runs (a sleeping PC cuts power to the drive in the middle of
/// a firmware erase or an overwrite). SetThreadExecutionState(ES_CONTINUOUS) is bound to the calling thread and lapses
/// when that thread exits, so the request is held by a dedicated thread that lives until <see cref="IDisposable.Dispose"/>.
/// It does not prevent a sleep the user starts explicitly (lid, power button) or a shutdown.
/// </summary>
public static partial class SystemSleepBlocker
{
    private const uint EsSystemRequired = 0x00000001;
    private const uint EsContinuous = 0x80000000;

    /// <summary>Returns the previous execution state, or 0 on failure.</summary>
    [LibraryImport("kernel32.dll")]
    private static partial uint SetThreadExecutionState(uint esFlags);

    /// <summary>Starts blocking idle sleep. Returns null when it could not be set (not Windows, or the call failed);
    /// dispose the returned object to allow sleep again.</summary>
    public static IDisposable? TryBlock()
    {
        if (!OperatingSystem.IsWindows()) return null;
        var holder = new Holder();
        return holder.Start() ? holder : null;
    }

    private sealed class Holder : IDisposable
    {
        private readonly ManualResetEventSlim _started = new(false);
        private readonly ManualResetEventSlim _release = new(false);
        private Thread? _thread;
        private bool _blocked;
        private int _disposed;

        public bool Start()
        {
            _thread = new Thread(Hold) { IsBackground = true, Name = "SecureErase sleep blocker" };
            _thread.Start();
            _started.Wait();
            if (!_blocked) Dispose();
            return _blocked;
        }

        private void Hold()
        {
            try
            {
                _blocked = SetThreadExecutionState(EsContinuous | EsSystemRequired) != 0;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                _blocked = false;
            }
            _started.Set();
            if (!_blocked) return;
            _release.Wait();
            SetThreadExecutionState(EsContinuous);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            _release.Set();
            _thread?.Join(TimeSpan.FromSeconds(5));
        }
    }
}
