namespace SecureErase.Core;

/// <summary>
/// Erase method. The declaration order of the concrete firmware methods is also the preference order
/// used by <see cref="Auto"/> (see <see cref="EraseMethods.AutoPreferenceOrder"/>).
/// </summary>
public enum EraseMethod
{
    /// <summary>Let the planner choose: the first available firmware method in
    /// <see cref="EraseMethods.AutoPreferenceOrder"/>, falling through to the next one when a method is refused
    /// before it changed the device, and finally to <see cref="Overwrite"/> when
    /// <see cref="EraseRequest.AllowOverwriteFallback"/> is true.</summary>
    Auto = 0,

    /// <summary>NVMe Sanitize (admin opcode 84h), SANACT=4 crypto erase. Whole NVM subsystem (all namespaces).</summary>
    NvmeSanitizeCryptoErase,
    /// <summary>NVMe Sanitize (84h), SANACT=2 block erase. Whole NVM subsystem (all namespaces).</summary>
    NvmeSanitizeBlockErase,
    /// <summary>NVMe Format NVM (80h) with SES=2 cryptographic erase, current LBA format preserved.</summary>
    NvmeFormatCryptoErase,
    /// <summary>NVMe Format NVM (80h) with SES=1 user data erase, current LBA format preserved.</summary>
    NvmeFormatUserDataErase,
    /// <summary>ATA SANITIZE DEVICE (B4h) / CRYPTO SCRAMBLE EXT (feature 0011h).</summary>
    AtaSanitizeCryptoScramble,
    /// <summary>ATA SANITIZE DEVICE (B4h) / BLOCK ERASE EXT (feature 0012h).</summary>
    AtaSanitizeBlockErase,
    /// <summary>ATA SECURITY ERASE UNIT (F4h), enhanced mode.</summary>
    AtaSecurityEraseEnhanced,
    /// <summary>ATA SECURITY ERASE UNIT (F4h), normal mode.</summary>
    AtaSecurityErase,
    /// <summary>Windows IOCTL_STORAGE_REINITIALIZE_MEDIA. Microsoft gives "no guarantee" about the result;
    /// success is only reported when additionally confirmed (NVMe sanitize status log and/or read-back verification).</summary>
    WindowsReinitializeMedia,
    /// <summary>Whole-drive software overwrite through normal write commands (see <see cref="OverwriteOptions"/>).</summary>
    Overwrite,
}

/// <summary>Groups methods by the component that executes them (one <see cref="IFirmwareEraser"/> per firmware family).</summary>
public enum EraseMethodFamily
{
    /// <summary><see cref="EraseMethod.Auto"/> only.</summary>
    None = 0,
    Nvme,
    Ata,
    ReinitializeMedia,
    Overwrite,
}

/// <summary>NIST SP 800-88 sanitization category that a method can achieve when it succeeds and is verified.</summary>
public enum SanitizationLevel
{
    /// <summary>No claim can be made (method did not succeed, or the underlying action is not known).</summary>
    Unknown = 0,
    /// <summary>Clear: protects against simple non-invasive recovery. On flash media, over-provisioned and
    /// remapped blocks are NOT reached.</summary>
    Clear,
    /// <summary>Purge: recovery infeasible with state-of-the-art laboratory techniques (firmware sanitize / crypto erase).</summary>
    Purge,
}

/// <summary>Static metadata about <see cref="EraseMethod"/> values.</summary>
public static class EraseMethods
{
    /// <summary>Order in which <see cref="EraseMethod.Auto"/> tries firmware methods. <see cref="EraseMethod.Overwrite"/>
    /// is not in this list; it is appended by the planner only when overwrite fallback is allowed.</summary>
    public static IReadOnlyList<EraseMethod> AutoPreferenceOrder { get; } =
    [
        EraseMethod.NvmeSanitizeCryptoErase,
        EraseMethod.NvmeSanitizeBlockErase,
        EraseMethod.NvmeFormatCryptoErase,
        EraseMethod.NvmeFormatUserDataErase,
        EraseMethod.AtaSanitizeCryptoScramble,
        EraseMethod.AtaSanitizeBlockErase,
        EraseMethod.AtaSecurityEraseEnhanced,
        EraseMethod.AtaSecurityErase,
        EraseMethod.WindowsReinitializeMedia,
    ];

    /// <summary>Every concrete method (everything except <see cref="EraseMethod.Auto"/>), in declaration order.</summary>
    public static IReadOnlyList<EraseMethod> AllConcrete { get; } =
        Enum.GetValues<EraseMethod>().Where(m => m != EraseMethod.Auto).ToArray();

    public static EraseMethodFamily GetFamily(this EraseMethod method) => method switch
    {
        EraseMethod.NvmeSanitizeCryptoErase or EraseMethod.NvmeSanitizeBlockErase
            or EraseMethod.NvmeFormatCryptoErase or EraseMethod.NvmeFormatUserDataErase => EraseMethodFamily.Nvme,
        EraseMethod.AtaSanitizeCryptoScramble or EraseMethod.AtaSanitizeBlockErase
            or EraseMethod.AtaSecurityEraseEnhanced or EraseMethod.AtaSecurityErase => EraseMethodFamily.Ata,
        EraseMethod.WindowsReinitializeMedia => EraseMethodFamily.ReinitializeMedia,
        EraseMethod.Overwrite => EraseMethodFamily.Overwrite,
        _ => EraseMethodFamily.None,
    };

    /// <summary>True for methods executed by drive firmware (everything except Auto and Overwrite).</summary>
    public static bool IsFirmware(this EraseMethod method) =>
        method.GetFamily() is EraseMethodFamily.Nvme or EraseMethodFamily.Ata or EraseMethodFamily.ReinitializeMedia;

    /// <summary>
    /// The best NIST SP 800-88 category the method can claim on success. Conservative mapping:
    /// NVMe/ATA Sanitize and NVMe Format with secure erase = Purge; ATA Security Erase = Clear (it is only Clear
    /// on flash); Overwrite = Clear; ReinitializeMedia = Unknown (Microsoft: "no guarantee"); Auto = Unknown.
    /// </summary>
    public static SanitizationLevel GetSanitizationLevel(this EraseMethod method) => method switch
    {
        EraseMethod.NvmeSanitizeCryptoErase or EraseMethod.NvmeSanitizeBlockErase
            or EraseMethod.NvmeFormatCryptoErase or EraseMethod.NvmeFormatUserDataErase
            or EraseMethod.AtaSanitizeCryptoScramble or EraseMethod.AtaSanitizeBlockErase => SanitizationLevel.Purge,
        EraseMethod.AtaSecurityEraseEnhanced or EraseMethod.AtaSecurityErase or EraseMethod.Overwrite => SanitizationLevel.Clear,
        _ => SanitizationLevel.Unknown,
    };

    /// <summary>Korean display name of the method.</summary>
    public static string GetDisplayName(this EraseMethod method) => Strings.MethodName(method);

    /// <summary>Stable lower-case identifier for CLI arguments and reports, e.g. <c>nvme-sanitize-crypto</c>.</summary>
    public static string GetId(this EraseMethod method) => method switch
    {
        EraseMethod.Auto => "auto",
        EraseMethod.NvmeSanitizeCryptoErase => "nvme-sanitize-crypto",
        EraseMethod.NvmeSanitizeBlockErase => "nvme-sanitize-block",
        EraseMethod.NvmeFormatCryptoErase => "nvme-format-crypto",
        EraseMethod.NvmeFormatUserDataErase => "nvme-format-user",
        EraseMethod.AtaSanitizeCryptoScramble => "ata-sanitize-crypto",
        EraseMethod.AtaSanitizeBlockErase => "ata-sanitize-block",
        EraseMethod.AtaSecurityEraseEnhanced => "ata-security-enhanced",
        EraseMethod.AtaSecurityErase => "ata-security",
        EraseMethod.WindowsReinitializeMedia => "reinitialize",
        EraseMethod.Overwrite => "overwrite",
        _ => method.ToString().ToLowerInvariant(),
    };

    /// <summary>Parses an id produced by <see cref="GetId"/> (case-insensitive). Returns false for unknown ids.</summary>
    public static bool TryParseId(string? id, out EraseMethod method)
    {
        foreach (var m in Enum.GetValues<EraseMethod>())
        {
            if (string.Equals(m.GetId(), id?.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                method = m;
                return true;
            }
        }
        method = EraseMethod.Auto;
        return false;
    }
}
