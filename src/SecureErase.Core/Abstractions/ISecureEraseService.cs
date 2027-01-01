namespace SecureErase.Core;

/// <summary>
/// The facade used by the CLI and the GUI. Thread-safe for read operations; only one ExecuteAsync may run at a time
/// per service instance (a second concurrent call throws <see cref="InvalidOperationException"/>).
/// </summary>
public interface ISecureEraseService
{
    /// <summary>OS / process facts (elevation, WinPE, version).</summary>
    IPlatformEnvironment Environment { get; }

    /// <summary>Fresh list of physical disks, ordered by index, including protected ones (so the UI can show why they
    /// are not selectable).</summary>
    /// <exception cref="Win32IoException">Enumeration failed.</exception>
    IReadOnlyList<DiskInfo> GetDisks();

    /// <summary>
    /// Read-only probe of what each method could do on <paramref name="disk"/>. Never modifies the device and never
    /// throws for device/OS failures (they become <see cref="MethodAvailability.Unknown"/> entries and
    /// <see cref="EraseCapabilities.ProbeLog"/> lines). For protected disks every method is reported
    /// <see cref="MethodAvailability.Blocked"/> without touching the device.
    /// </summary>
    EraseCapabilities GetCapabilities(DiskInfo disk);

    /// <summary>The phrase the user must type for <paramref name="disk"/> (= <see cref="ConfirmationPhrase.For"/>).</summary>
    string GetConfirmationPhrase(DiskInfo disk);

    /// <summary>
    /// Re-enumerates the disk, validates safety WITHOUT the confirmation token, probes capabilities and returns the
    /// ordered plan. Never modifies the device. Does not throw for refusals (see <see cref="ErasePlan.Safety"/>).
    /// </summary>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    Task<ErasePlan> PlanAsync(EraseRequest request, CancellationToken cancellationToken = default);

    /// <summary>
    /// Executes the request: re-enumerate + full safety validation (including the confirmation token) → probe → plan →
    /// open exclusive session (lock + dismount all volumes) → try plan steps in order → post-erase verification →
    /// delete drive layout / update properties → release.
    /// <para>NEVER throws for operational failures, refusals or cancellation: the returned <see cref="EraseResult"/>
    /// tells what happened (<see cref="EraseOutcome.Refused"/> when the safety policy refused and nothing was touched;
    /// <see cref="EraseOutcome.Canceled"/> on cancellation). Only argument errors and concurrent-call misuse throw.</para>
    /// <para><see cref="EraseResult.Success"/> is true only for a verifiably successful erase.</para>
    /// <para>Runs its blocking work on the thread pool; <paramref name="progress"/> callbacks are invoked through
    /// <see cref="IProgress{T}.Report"/> (a <see cref="Progress{T}"/> created on a UI thread marshals automatically).</para>
    /// </summary>
    Task<EraseResult> ExecuteAsync(EraseRequest request, IProgress<EraseProgress>? progress = null, CancellationToken cancellationToken = default);
}

/// <summary>The three platform services the native layer must supply to compose an <see cref="ISecureEraseService"/>.</summary>
/// <param name="Enumerator">Disk enumeration.</param>
/// <param name="Sessions">Disk session factory (lock/dismount/open, transports).</param>
/// <param name="Environment">OS / process facts.</param>
public sealed record PlatformServices(IDiskEnumerator Enumerator, IDiskSessionFactory Sessions, IPlatformEnvironment Environment);

/// <summary>
/// Creates the <see cref="ISecureEraseService"/>. Composition is split over two partial-method hooks so the native
/// layer and the engine can be developed independently without editing this file:
/// <list type="bullet">
/// <item><c>Windows/SecureEraseServiceFactory.Windows.cs</c> implements <c>CreateWindowsPlatform</c> (native layer).</item>
/// <item><c>Engine/SecureEraseServiceFactory.Engine.cs</c> implements <c>ComposeService</c> (engine).</item>
/// </list>
/// Until both exist, <see cref="CreateForCurrentPlatform"/> throws <see cref="NotImplementedException"/> on Windows.
/// </summary>
public static partial class SecureEraseServiceFactory
{
    /// <summary>Creates the real service for the running OS.</summary>
    /// <exception cref="PlatformNotSupportedException">Not running on Windows.</exception>
    public static ISecureEraseService CreateForCurrentPlatform()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException(Strings.WindowsOnly);

        PlatformServices? platform = null;
        CreateWindowsPlatform(ref platform);
        if (platform is null)
            throw new NotImplementedException("Windows platform layer is not wired (CreateWindowsPlatform).");
        return Create(platform);
    }

    /// <summary>Composes the platform-neutral service over the given platform services. Used by
    /// <see cref="CreateForCurrentPlatform"/> and by tests with fake platform services (works on any OS).</summary>
    public static ISecureEraseService Create(PlatformServices platform)
    {
        ArgumentNullException.ThrowIfNull(platform);
        ISecureEraseService? service = null;
        ComposeService(platform, ref service);
        return service ?? throw new NotImplementedException("Engine is not wired (ComposeService).");
    }

    /// <summary>Native layer hook: assign the Windows implementations to <paramref name="platform"/>.
    /// Only called when OperatingSystem.IsWindows() is true.</summary>
    static partial void CreateWindowsPlatform(ref PlatformServices? platform);

    /// <summary>Engine hook: assign the composed service (SecureEraseService with default engine components).</summary>
    static partial void ComposeService(PlatformServices platform, ref ISecureEraseService? service);
}
