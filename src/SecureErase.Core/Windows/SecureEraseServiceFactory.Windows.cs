using System.Runtime.Versioning;

namespace SecureErase.Core;

public static partial class SecureEraseServiceFactory
{
    /// <summary>Native layer hook: only called when OperatingSystem.IsWindows() is true.</summary>
    static partial void CreateWindowsPlatform(ref PlatformServices? platform)
    {
        if (!OperatingSystem.IsWindows()) return;
        platform = CreateWindowsPlatformServices();
    }

    [SupportedOSPlatform("windows")]
    private static PlatformServices CreateWindowsPlatformServices() =>
        new(new WindowsDiskEnumerator(), new WindowsDiskSessionFactory(), new WindowsPlatformEnvironment());
}
