namespace SecureErase.Core;

/// <summary>Why the safety policy refuses a request.</summary>
public enum SafetyViolation
{
    None = 0,
    /// <summary>No disk with the requested index exists any more.</summary>
    DiskNotFound,
    /// <summary>The disk at the index is not the one the user selected (serial/model/size/bus changed).</summary>
    IdentityMismatch,
    /// <summary>The disk is protected (<see cref="DiskInfo.IsProtected"/>). There is no override.</summary>
    ProtectedDisk,
    /// <summary>The typed confirmation does not equal the required phrase.</summary>
    ConfirmationMismatch,
    /// <summary>The disk is read-only / write protected.</summary>
    ReadOnlyDisk,
    /// <summary>The process is not elevated.</summary>
    NotElevated,
    /// <summary>The options are invalid (no passes, bad chunk size, ...).</summary>
    InvalidOptions,
    /// <summary>The disk reports a size of zero or an invalid sector size.</summary>
    InvalidDisk,
}

/// <summary>Verdict of <see cref="ISafetyPolicy"/>.</summary>
/// <param name="Allowed">True when the request may proceed.</param>
/// <param name="Violation">The first violation found; <see cref="SafetyViolation.None"/> when allowed.</param>
/// <param name="Message">Korean explanation; empty when allowed.</param>
public sealed record SafetyCheckResult(bool Allowed, SafetyViolation Violation, string Message)
{
    /// <summary>The "allowed" verdict.</summary>
    public static SafetyCheckResult Ok { get; } = new(true, SafetyViolation.None, "");

    /// <summary>Creates a refusal.</summary>
    public static SafetyCheckResult Refuse(SafetyViolation violation, string message) => new(false, violation, message);
}

/// <summary>
/// The phrase a user must type to confirm the destruction of a specific disk.
/// <para>Definition: take the serial number; keep only ASCII letters and digits, upper-cased. When that is empty, do
/// the same with the model. When that is empty too, use <c>DISK{Index}</c>. Keep at most the LAST
/// <see cref="MaxTailLength"/> characters. The phrase is <c>ERASE-{tail}</c>, e.g. <c>ERASE-5A3B9K2L</c>.</para>
/// </summary>
public static class ConfirmationPhrase
{
    /// <summary>Fixed prefix of every phrase.</summary>
    public const string Prefix = "ERASE-";
    /// <summary>Maximum number of identifying characters after the prefix.</summary>
    public const int MaxTailLength = 8;

    /// <summary>Returns the required phrase for <paramref name="disk"/>.</summary>
    public static string For(DiskInfo disk)
    {
        ArgumentNullException.ThrowIfNull(disk);
        string tail = Sanitize(disk.SerialNumber);
        if (tail.Length == 0) tail = Sanitize(disk.Model);
        if (tail.Length == 0) tail = "DISK" + disk.Index.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (tail.Length > MaxTailLength) tail = tail[^MaxTailLength..];
        return Prefix + tail;
    }

    /// <summary>True when <paramref name="token"/>, after trimming leading/trailing white space, is EXACTLY
    /// (ordinal, case-sensitive) the phrase for <paramref name="disk"/>. Null/empty never matches.</summary>
    public static bool Matches(DiskInfo disk, string? token) =>
        !string.IsNullOrWhiteSpace(token) && string.Equals(token.Trim(), For(disk), StringComparison.Ordinal);

    private static string Sanitize(string? s) =>
        string.IsNullOrEmpty(s) ? "" : new string(s.Where(char.IsAsciiLetterOrDigit).Select(char.ToUpperInvariant).ToArray());
}
