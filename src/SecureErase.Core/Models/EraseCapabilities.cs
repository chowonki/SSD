namespace SecureErase.Core;

/// <summary>Whether a method can be used on a specific disk right now.</summary>
public enum MethodAvailability
{
    /// <summary>The probe could not decide (e.g. IDENTIFY failed). Treated as not usable by Auto.</summary>
    Unknown = 0,
    /// <summary>Device reports support and nothing known blocks it.</summary>
    Available,
    /// <summary>Device reports support, but Windows is documented to refuse the command outside WinPE or on this
    /// OS version. Only an actual attempt can tell; a refusal happens before the device is modified.</summary>
    AvailableUnconfirmed,
    /// <summary>Device supports the method but its current state forbids it (see <see cref="MethodCapability.BlockReason"/>).</summary>
    Blocked,
    /// <summary>Device (or its bus/bridge) does not support the method.</summary>
    NotSupported,
}

/// <summary>Why a method is <see cref="MethodAvailability.Blocked"/>, <see cref="MethodAvailability.NotSupported"/>
/// or <see cref="MethodAvailability.AvailableUnconfirmed"/>.</summary>
public enum CapabilityBlockReason
{
    None = 0,
    /// <summary>Method belongs to a different bus/protocol than the disk (e.g. NVMe method on a SATA disk).</summary>
    WrongProtocol,
    /// <summary>Device does not advertise the feature (OACS/SANICAP/FNA bit, IDENTIFY word 59/82/128).</summary>
    NotSupportedByDevice,
    /// <summary>ATA Security is frozen (IDENTIFY word 128 bit 3): power cycle / WinPE needed.</summary>
    AtaSecurityFrozen,
    /// <summary>ATA Security is locked (word 128 bit 2).</summary>
    AtaSecurityLocked,
    /// <summary>ATA Security is already enabled (word 128 bit 1): a user password exists that this tool did not set.</summary>
    AtaSecurityEnabled,
    /// <summary>ATA Security attempt counter expired (word 128 bit 4): power cycle needed.</summary>
    AtaSecurityCountExpired,
    /// <summary>ATA Sanitize is in the frozen state (SANITIZE STATUS count bit 13).</summary>
    AtaSanitizeFrozen,
    /// <summary>A sanitize operation is already in progress on the device.</summary>
    SanitizeInProgress,
    /// <summary>A previous sanitize failed and the device is in sanitize failure mode.</summary>
    PreviousSanitizeFailed,
    /// <summary>Windows documents this command as WinPE-only (or unsupported on this OS build).</summary>
    RestrictedByOperatingSystem,
    /// <summary>The pass-through path is not available (USB bridge / RAID driver rejects the IOCTL).</summary>
    PassThroughUnavailable,
    /// <summary>The probe itself failed; see <see cref="MethodCapability.ProbeStatus"/>.</summary>
    ProbeFailed,
    /// <summary>Disk is read-only / write protected.</summary>
    ReadOnly,
    /// <summary>The NVMe controller has (or may have) more than one namespace. Sanitize and a secure-erase Format act on
    /// ALL namespaces, which appear as other disks, so the method is refused.</summary>
    MultipleNamespaces,
}

/// <summary>Freeze state relevant to a method (ATA Security freeze for Security Erase, Sanitize freeze for ATA Sanitize).</summary>
public enum FreezeState
{
    /// <summary>The method has no freeze concept (NVMe, overwrite, reinitialize).</summary>
    NotApplicable = 0,
    NotFrozen,
    Frozen,
    /// <summary>Could not be determined.</summary>
    Unknown,
}

/// <summary>Capability of one concrete <see cref="EraseMethod"/> on one disk.</summary>
public sealed record MethodCapability
{
    public required EraseMethod Method { get; init; }
    public required MethodAvailability Availability { get; init; }
    public CapabilityBlockReason BlockReason { get; init; } = CapabilityBlockReason.None;

    /// <summary>Korean explanation for the user when the method is not plainly <see cref="MethodAvailability.Available"/>;
    /// empty otherwise.</summary>
    public string BlockReasonText { get; init; } = "";

    public FreezeState FreezeState { get; init; } = FreezeState.NotApplicable;

    /// <summary>Estimated duration as reported by the device (ATA word 89/90, NVMe sanitize log estimates) or computed
    /// (overwrite); null when unknown / not reported.</summary>
    public TimeSpan? EstimatedDuration { get; init; }

    /// <summary>Best NIST category on verified success (same as <see cref="EraseMethods.GetSanitizationLevel"/>).</summary>
    public SanitizationLevel SanitizationLevel { get; init; }

    /// <summary>Raw status of the failed probe command, when <see cref="BlockReason"/> is
    /// <see cref="CapabilityBlockReason.ProbeFailed"/> or <see cref="CapabilityBlockReason.PassThroughUnavailable"/>.</summary>
    public DeviceStatus? ProbeStatus { get; init; }

    /// <summary>True when the user may select the method (Available or AvailableUnconfirmed).</summary>
    public bool IsSelectable => Availability is MethodAvailability.Available or MethodAvailability.AvailableUnconfirmed;
}

/// <summary>ATA Security feature set state decoded from IDENTIFY DEVICE word 128 (and 89/90).</summary>
public sealed record AtaSecurityState
{
    public bool Supported { get; init; }
    public bool Enabled { get; init; }
    public bool Locked { get; init; }
    public bool Frozen { get; init; }
    public bool CountExpired { get; init; }
    public bool EnhancedEraseSupported { get; init; }
    /// <summary>Device estimate for normal erase (word 89); null when not specified.</summary>
    public TimeSpan? NormalEraseTime { get; init; }
    /// <summary>Device estimate for enhanced erase (word 90); null when not specified.</summary>
    public TimeSpan? EnhancedEraseTime { get; init; }
}

/// <summary>
/// Result of probing one disk: exactly one <see cref="MethodCapability"/> for every concrete method
/// (<see cref="EraseMethods.AllConcrete"/>), including <see cref="EraseMethod.Overwrite"/>. Probing is read-only
/// and never changes device state.
/// </summary>
public sealed record EraseCapabilities
{
    /// <summary>Identity of the probed disk.</summary>
    public required DiskIdentity Disk { get; init; }
    public required int DiskIndex { get; init; }

    /// <summary>One entry per concrete method, in <see cref="EraseMethods.AllConcrete"/> order.</summary>
    public required IReadOnlyList<MethodCapability> Methods { get; init; }

    /// <summary>ATA Security state; null when the disk is not ATA or IDENTIFY failed.</summary>
    public AtaSecurityState? AtaSecurity { get; init; }

    /// <summary>Diagnostics produced while probing (failed IOCTLs with their Win32 codes etc.).</summary>
    public IReadOnlyList<EraseLogEntry> ProbeLog { get; init; } = [];

    /// <summary>Returns the capability for a concrete method. For a method missing from <see cref="Methods"/> (or Auto)
    /// returns a synthetic entry with <see cref="MethodAvailability.Unknown"/>.</summary>
    public MethodCapability Get(EraseMethod method) =>
        Methods.FirstOrDefault(m => m.Method == method)
        ?? new MethodCapability { Method = method, Availability = MethodAvailability.Unknown };

    /// <summary>Methods the user may select, in preference order.</summary>
    public IEnumerable<MethodCapability> Selectable => Methods.Where(m => m.IsSelectable);
}
