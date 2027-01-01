namespace SecureErase.Core;

// =====================================================================================================================
// Thin device transports. These are the A/B boundary for firmware commands:
//   * The native layer (Windows/) implements them as a LITERAL translation of one documented IOCTL each.
//   * The engine (Engine/) builds the commands (CDBs, task files, CDW10 values), decides ordering, interprets
//     registers / sense data / log pages, and is unit tested against fakes of these interfaces.
// RULE: transports NEVER throw for a command the OS or device rejected; they return the raw codes. They throw only
// ArgumentException / ObjectDisposedException for caller bugs. They never retry and never interpret device status.
// =====================================================================================================================

/// <summary>Result of an IOCTL that returns no data. <see cref="Win32Error"/> is 0 when DeviceIoControl returned TRUE.</summary>
public readonly record struct Win32Result(int Win32Error)
{
    public bool Succeeded => Win32Error == 0;
    public static Win32Result Success => new(0);
}

/// <summary>Limits of the Windows pass-through IOCTLs that the engine has to plan around.</summary>
public static class PassThroughLimits
{
    /// <summary>Largest TimeOutValue (seconds) the Windows port drivers accept for IOCTL_SCSI_PASS_THROUGH /
    /// IOCTL_ATA_PASS_THROUGH: 30 hours. Larger values are rejected with ERROR_INVALID_PARAMETER before the command
    /// reaches the device. (Not in the SDK headers; matches the port-driver validation. Clamping is harmless on a
    /// stack that would accept more.)</summary>
    public const int MaxTimeoutSeconds = 30 * 60 * 60;

    /// <summary>Clamps a positive timeout to <see cref="MaxTimeoutSeconds"/>.</summary>
    public static int ClampTimeout(int seconds) => Math.Min(seconds, MaxTimeoutSeconds);
}

/// <summary>Data direction of a pass-through command.</summary>
public enum DataDirection
{
    None = 0,
    /// <summary>Device to host.</summary>
    In,
    /// <summary>Host to device.</summary>
    Out,
}

// ---------------------------------------------------------------------------------------------------------------------
// ATA (IOCTL_ATA_PASS_THROUGH)
// ---------------------------------------------------------------------------------------------------------------------

/// <summary>
/// One ATA command expressed as logical registers. The transport maps them to ATA_PASS_THROUGH_EX task files:
/// CurrentTaskFile = {Features 7:0, Count 7:0, LBA 7:0, LBA 15:8, LBA 23:16, Device, Command, 0};
/// PreviousTaskFile = {Features 15:8, Count 15:8, LBA 31:24, LBA 39:32, LBA 47:40, 0, 0, 0} (only when <see cref="Is48Bit"/>).
/// </summary>
public sealed record AtaCommand
{
    /// <summary>Command register (e.g. 0xEC IDENTIFY DEVICE).</summary>
    public required byte Command { get; init; }
    /// <summary>FEATURE field (16 bits; high byte used only when <see cref="Is48Bit"/>).</summary>
    public ushort Features { get; init; }
    /// <summary>COUNT field (16 bits; high byte used only when <see cref="Is48Bit"/>).</summary>
    public ushort Count { get; init; }
    /// <summary>LBA field (48 bits when <see cref="Is48Bit"/>, otherwise the low 24 bits are sent).</summary>
    public ulong Lba { get; init; }
    /// <summary>Device register.</summary>
    public byte Device { get; init; }
    /// <summary>True for 48-bit (EXT) commands: sets ATA_FLAGS_48BIT_COMMAND and sends/returns the high-order bytes.</summary>
    public bool Is48Bit { get; init; }
    /// <summary>None = non-data; In = PIO data-in; Out = PIO data-out.</summary>
    public DataDirection Direction { get; init; } = DataDirection.None;
    /// <summary>Payload for data-out commands (length must be a multiple of 512); null otherwise.</summary>
    public byte[]? DataOut { get; init; }
    /// <summary>Number of bytes expected for data-in commands (multiple of 512); 0 otherwise.</summary>
    public int DataInLength { get; init; }
    /// <summary>Command timeout in seconds (&gt; 0).</summary>
    public int TimeoutSeconds { get; init; } = 30;
}

/// <summary>
/// Raw outcome of an ATA command. The command succeeded at ATA level only when <see cref="Win32Error"/> is 0 AND
/// <see cref="RegistersValid"/> AND (Status &amp; (ERR 0x01 | DF 0x20 | DRQ 0x08)) == 0 — see <see cref="IsSuccess"/>.
/// A TRUE return from DeviceIoControl alone does NOT mean the ATA command succeeded.
/// </summary>
public sealed record AtaCommandResult
{
    /// <summary>GetLastError when the IOCTL failed; 0 when it returned TRUE.</summary>
    public required int Win32Error { get; init; }
    /// <summary>True when the output registers below were returned by the driver (always true for a TRUE
    /// IOCTL_ATA_PASS_THROUGH; on the SAT path only when the sense data contained them).</summary>
    public bool RegistersValid { get; init; }
    /// <summary>Status register (output of CurrentTaskFile[6]).</summary>
    public byte Status { get; init; }
    /// <summary>Error register (output of CurrentTaskFile[0]).</summary>
    public byte Error { get; init; }
    /// <summary>COUNT output (16 bits; high byte valid only for 48-bit commands with <see cref="HighOrderValid"/>).</summary>
    public ushort Count { get; init; }
    /// <summary>LBA output (48 bits; bits 47:24 valid only with <see cref="HighOrderValid"/>).</summary>
    public ulong Lba { get; init; }
    /// <summary>Device register output.</summary>
    public byte Device { get; init; }
    /// <summary>True when the high-order output bytes (PreviousTaskFile) are valid.</summary>
    public bool HighOrderValid { get; init; }
    /// <summary>Data returned by a data-in command (exactly the requested length on success); empty otherwise.</summary>
    public byte[] DataIn { get; init; } = [];

    public const byte StatusErr = 0x01;
    public const byte StatusDrq = 0x08;
    public const byte StatusDf = 0x20;
    public const byte StatusDrdy = 0x40;
    public const byte StatusBsy = 0x80;
    public const byte ErrorAbrt = 0x04;

    /// <summary>True when the IOCTL succeeded, registers are valid and Status has none of ERR, DF, DRQ set.</summary>
    public bool IsSuccess => Win32Error == 0 && RegistersValid && (Status & (StatusErr | StatusDf | StatusDrq)) == 0;

    /// <summary>Raw codes for logging.</summary>
    public DeviceStatus ToDeviceStatus() => new()
    {
        Win32Error = Win32Error,
        AtaStatus = RegistersValid ? Status : null,
        AtaError = RegistersValid ? Error : null,
    };
}

/// <summary>Sends one ATA command with IOCTL_ATA_PASS_THROUGH (0x0004D02C) on the disk handle. Literal, no retries.</summary>
public interface IAtaPassThrough
{
    /// <summary>Executes <paramref name="command"/> synchronously and returns the raw result (never throws for I/O failures).</summary>
    AtaCommandResult Execute(AtaCommand command);
}

// ---------------------------------------------------------------------------------------------------------------------
// SCSI (IOCTL_SCSI_PASS_THROUGH) — used for SAT ATA PASS-THROUGH (USB bridges) and SCSI SANITIZE (StorNVMe translation)
// ---------------------------------------------------------------------------------------------------------------------

/// <summary>One SCSI command.</summary>
public sealed record ScsiCommand
{
    /// <summary>The CDB (6, 10, 12 or 16 bytes).</summary>
    public required byte[] Cdb { get; init; }
    public DataDirection Direction { get; init; } = DataDirection.None;
    /// <summary>Payload for data-out; null otherwise.</summary>
    public byte[]? DataOut { get; init; }
    /// <summary>Expected byte count for data-in; 0 otherwise.</summary>
    public int DataInLength { get; init; }
    /// <summary>Timeout in seconds (&gt; 0). For blocking commands (SANITIZE with IMMED=0) it must cover the whole operation.</summary>
    public int TimeoutSeconds { get; init; } = 30;
}

/// <summary>Raw outcome of a SCSI command.</summary>
public sealed record ScsiCommandResult
{
    /// <summary>GetLastError when the IOCTL failed; 0 when it returned TRUE.</summary>
    public required int Win32Error { get; init; }
    /// <summary>SCSI status byte (0x00 GOOD, 0x02 CHECK CONDITION); meaningful only when <see cref="Win32Error"/> is 0.</summary>
    public byte ScsiStatus { get; init; }
    /// <summary>Sense bytes actually returned (length = SenseInfoLength reported by the driver); may be empty.</summary>
    public byte[] Sense { get; init; } = [];
    /// <summary>Data returned by a data-in command; empty otherwise.</summary>
    public byte[] DataIn { get; init; } = [];

    /// <summary>True when the IOCTL succeeded and the status is GOOD.</summary>
    public bool IsGood => Win32Error == 0 && ScsiStatus == 0;
}

/// <summary>Sends one SCSI command with IOCTL_SCSI_PASS_THROUGH (0x0004D004) with a 32-byte sense buffer. Literal, no retries.</summary>
public interface IScsiPassThrough
{
    /// <summary>Executes <paramref name="command"/> synchronously and returns the raw result (never throws for I/O failures).</summary>
    ScsiCommandResult Execute(ScsiCommand command);
}

// ---------------------------------------------------------------------------------------------------------------------
// NVMe (IOCTL_STORAGE_QUERY_PROPERTY protocol-specific queries, IOCTL_STORAGE_PROTOCOL_COMMAND)
// ---------------------------------------------------------------------------------------------------------------------

/// <summary>Which protocol-specific property id a query uses.</summary>
public enum NvmeQueryScope
{
    /// <summary>StorageAdapterProtocolSpecificProperty (49): controller scope.</summary>
    Adapter = 0,
    /// <summary>StorageDeviceProtocolSpecificProperty (50): namespace scope.</summary>
    Device,
}

/// <summary>Result of an NVMe data query. <see cref="Data"/> is non-empty only when <see cref="Win32Error"/> is 0.
/// When DeviceIoControl returned TRUE but the returned descriptor failed validation (Version/Size != 48, short data),
/// the transport reports <see cref="Win32IoException.ErrorInvalidData"/> (13).</summary>
public sealed record NvmeDataResult
{
    public required int Win32Error { get; init; }
    public byte[] Data { get; init; } = [];
    public bool Succeeded => Win32Error == 0;
}

/// <summary>An NVMe admin command without data transfer (Format NVM, Sanitize). All CDW values are host-order.</summary>
public sealed record NvmeAdminCommand
{
    /// <summary>Opcode (0x80 Format NVM, 0x84 Sanitize).</summary>
    public required byte Opcode { get; init; }
    /// <summary>NSID placed in the command.</summary>
    public uint NamespaceId { get; init; }
    public uint Cdw10 { get; init; }
    public uint Cdw11 { get; init; }
    public uint Cdw12 { get; init; }
    public uint Cdw13 { get; init; }
    public uint Cdw14 { get; init; }
    public uint Cdw15 { get; init; }
    /// <summary>Sets STORAGE_PROTOCOL_COMMAND_FLAG_ADAPTER_REQUEST (0x80000000) so the NSID from the command is used.</summary>
    public bool AdapterRequest { get; init; }
    /// <summary>STORAGE_PROTOCOL_COMMAND.TimeOutValue in seconds (&gt; 0).</summary>
    public int TimeoutSeconds { get; init; } = 60;
}

/// <summary>Raw outcome of IOCTL_STORAGE_PROTOCOL_COMMAND. The command succeeded only when <see cref="IsSuccess"/>.</summary>
public sealed record NvmeCommandResult
{
    /// <summary>GetLastError when the IOCTL failed; 0 when it returned TRUE.</summary>
    public required int Win32Error { get; init; }
    /// <summary>STORAGE_PROTOCOL_COMMAND.ReturnStatus as read back from the buffer (1 = success). 0 when the IOCTL failed
    /// without updating the buffer.</summary>
    public uint ReturnStatus { get; init; }
    /// <summary>STORAGE_PROTOCOL_COMMAND.ErrorCode, raw (NVMe completion status field as delivered by Windows).</summary>
    public uint ErrorCode { get; init; }
    /// <summary>STORAGE_PROTOCOL_COMMAND.FixedProtocolReturnData (CQE DW0).</summary>
    public uint FixedProtocolReturnData { get; init; }

    public const uint StorageProtocolStatusSuccess = 1;

    /// <summary>True when DeviceIoControl returned TRUE and ReturnStatus == STORAGE_PROTOCOL_STATUS_SUCCESS (1).</summary>
    public bool IsSuccess => Win32Error == 0 && ReturnStatus == StorageProtocolStatusSuccess;

    /// <summary>Raw codes for logging.</summary>
    public DeviceStatus ToDeviceStatus() => new()
    {
        Win32Error = Win32Error,
        StorageProtocolStatus = ReturnStatus,
        NvmeStatus = ErrorCode,
    };
}

/// <summary>NVMe access on the disk handle. Literal IOCTL translation, no retries, no interpretation.</summary>
public interface INvmeDevice
{
    /// <summary>Identify Controller (CNS 1) via StorageAdapterProtocolSpecificProperty. 4096 bytes on success.</summary>
    NvmeDataResult IdentifyController();

    /// <summary>Identify Namespace (CNS 0) via StorageDeviceProtocolSpecificProperty for the namespace behind this
    /// disk handle (ProtocolDataRequestSubValue = <paramref name="namespaceId"/>; 0 lets the driver decide). 4096 bytes on success.</summary>
    NvmeDataResult IdentifyNamespace(uint namespaceId = 0);

    /// <summary>Get Log Page via IOCTL_STORAGE_QUERY_PROPERTY (NVMeDataTypeLogPage). <paramref name="length"/> is the
    /// requested byte count (&gt;= 512; 512 for the Sanitize Status log 0x81). Exactly <paramref name="length"/> bytes on success.</summary>
    NvmeDataResult GetLogPage(byte logId, int length, NvmeQueryScope scope);

    /// <summary>Sends a no-data admin command with IOCTL_STORAGE_PROTOCOL_COMMAND (ProtocolTypeNvme, CommandLength 64,
    /// CommandSpecific = ADMIN, 64-byte error-info buffer). Blocks until the driver completes the request.</summary>
    NvmeCommandResult SendAdminCommand(NvmeAdminCommand command);
}

// ---------------------------------------------------------------------------------------------------------------------
// IOCTL_STORAGE_REINITIALIZE_MEDIA
// ---------------------------------------------------------------------------------------------------------------------

/// <summary>Values of STORAGE_SANITIZE_METHOD.</summary>
public enum ReinitializeSanitizeMethod
{
    /// <summary>OS default (currently crypto erase).</summary>
    Default = 0,
    BlockErase = 1,
    CryptoErase = 2,
}

/// <summary>Contents of the optional STORAGE_REINITIALIZE_MEDIA input structure (Windows 11 / Server 2022+).</summary>
/// <param name="TimeoutSeconds">TimeoutInSeconds field.</param>
/// <param name="Method">SanitizeOption.SanitizeMethod (NVMe only).</param>
/// <param name="DisallowUnrestrictedSanitizeExit">SanitizeOption bit 4.</param>
public sealed record ReinitializeMediaOptions(
    uint TimeoutSeconds,
    ReinitializeSanitizeMethod Method = ReinitializeSanitizeMethod.Default,
    bool DisallowUnrestrictedSanitizeExit = false);
