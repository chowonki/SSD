using System.Runtime.Versioning;
using Microsoft.Win32;

namespace SecureErase.Core;

/// <summary>Facts about the running Windows installation and process.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsPlatformEnvironment : IPlatformEnvironment
{
    private readonly Lazy<bool> _isWindowsPE = new(DetectWindowsPE);

    public WindowsPlatformEnvironment() { }

    public bool IsWindowsPE => _isWindowsPE.Value;

    public bool IsElevated => Environment.IsPrivilegedProcess;

    public Version OSVersion
    {
        get
        {
            Version v = Environment.OSVersion.Version;
            return new Version(v.Major, v.Minor, Math.Max(0, v.Build));
        }
    }

    /// <summary>Windows PE is identified by the presence of HKLM\SYSTEM\CurrentControlSet\Control\MiniNT.
    /// A registry failure is reported as "not WinPE" (the conservative answer: full-Windows restrictions and
    /// fail-closed disk protection apply).</summary>
    internal static bool DetectWindowsPE()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\MiniNT");
            return key is not null;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }
}
