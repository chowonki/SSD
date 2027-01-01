namespace SecureErase.Cli;

/// <summary>Process exit codes of <c>secure-erase</c>.</summary>
public static class ExitCodes
{
    /// <summary>The command succeeded (for <c>erase</c>: the erase verifiably succeeded).</summary>
    public const int Success = 0;
    /// <summary>The erase (or another operation) failed.</summary>
    public const int Failed = 1;
    /// <summary>Invalid command line.</summary>
    public const int Usage = 2;
    /// <summary>Refused by the safety policy (protected disk, wrong confirmation phrase, ...). Nothing was touched.</summary>
    public const int Refused = 3;
    /// <summary>Canceled by the user.</summary>
    public const int Canceled = 4;
    /// <summary>Not running as administrator, or not a supported platform.</summary>
    public const int NotSupported = 5;
}
