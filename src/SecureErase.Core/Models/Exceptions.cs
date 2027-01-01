namespace SecureErase.Core;

/// <summary>Base class of all SecureErase exceptions. <see cref="Exception.Message"/> is Korean and user-presentable.</summary>
public class SecureEraseException : Exception
{
    public SecureEraseException(string message) : base(message) { }
    public SecureEraseException(string message, Exception? innerException) : base(message, innerException) { }
}

/// <summary>A Win32 call failed. Carries the raw GetLastError value and the name of the failed operation.</summary>
public class Win32IoException : SecureEraseException
{
    /// <summary>GetLastError value (e.g. 5 = ERROR_ACCESS_DENIED).</summary>
    public int Win32ErrorCode { get; }

    /// <summary>English name of the failed API / IOCTL, e.g. <c>CreateFile</c>, <c>WriteFile</c>, <c>FSCTL_LOCK_VOLUME</c>.</summary>
    public string Operation { get; }

    /// <summary>Byte offset of the failed I/O; null when not applicable.</summary>
    public long? Offset { get; }

    public Win32IoException(string operation, int win32ErrorCode, string? message = null, long? offset = null)
        : base(message ?? Strings.Win32Failure(operation, win32ErrorCode))
    {
        Operation = operation;
        Win32ErrorCode = win32ErrorCode;
        Offset = offset;
    }

    // Win32 error codes that classify the failure (winerror.h).
    public const int ErrorInvalidFunction = 1;
    public const int ErrorFileNotFound = 2;
    public const int ErrorAccessDenied = 5;
    public const int ErrorInvalidData = 13;
    public const int ErrorWriteProtect = 19;
    public const int ErrorNotReady = 21;
    public const int ErrorCrc = 23;
    public const int ErrorSectorNotFound = 27;
    public const int ErrorWriteFault = 29;
    public const int ErrorReadFault = 30;
    public const int ErrorGenFailure = 31;
    public const int ErrorSharingViolation = 32;
    public const int ErrorNotSupported = 50;
    public const int ErrorDevNotExist = 55;
    public const int ErrorInvalidParameter = 87;
    public const int ErrorSemTimeout = 121;
    public const int ErrorInsufficientBuffer = 122;
    public const int ErrorMoreData = 234;
    public const int ErrorMrMidNotFound = 317;
    public const int ErrorIoDevice = 1117;
    public const int ErrorDeviceNotConnected = 1167;

    /// <summary>True when the code means the device disappeared (21, 55, 1167): abort immediately, never retry.</summary>
    public bool IsDeviceGone => Win32ErrorCode is ErrorNotReady or ErrorDevNotExist or ErrorDeviceNotConnected;

    /// <summary>True for media-level I/O errors worth retrying / subdividing (23, 27, 29, 30, 121, 1117).</summary>
    public bool IsMediaError => Win32ErrorCode is ErrorCrc or ErrorSectorNotFound or ErrorWriteFault or ErrorReadFault
        or ErrorSemTimeout or ErrorIoDevice;
}

/// <summary>A volume on the target disk could not be locked or dismounted. Nothing on the disk was modified.</summary>
public sealed class VolumeLockException : Win32IoException
{
    /// <summary>Volume GUID path of the volume that could not be locked.</summary>
    public string VolumePath { get; }

    public VolumeLockException(string volumePath, string operation, int win32ErrorCode)
        : base(operation, win32ErrorCode, Strings.VolumeLockFailed(volumePath, win32ErrorCode))
    {
        VolumePath = volumePath;
    }
}

/// <summary>The safety policy refused the request. Thrown by <see cref="ISafetyPolicy.EnsureAllowed"/>.</summary>
public sealed class SafetyViolationException : SecureEraseException
{
    public SafetyCheckResult Result { get; }
    public SafetyViolation Violation => Result.Violation;

    public SafetyViolationException(SafetyCheckResult result) : base(result.Message)
    {
        Result = result;
    }
}

/// <summary>A device command (NVMe / ATA / SCSI) failed in a way that must abort the current method.</summary>
public sealed class DeviceCommandException : SecureEraseException
{
    /// <summary>Raw OS/device status codes of the failed command.</summary>
    public DeviceStatus Status { get; }
    /// <summary>English command name, e.g. <c>NVMe Sanitize</c>, <c>ATA SECURITY ERASE UNIT</c>.</summary>
    public string Command { get; }

    public DeviceCommandException(string command, DeviceStatus status, string? message = null)
        : base(message ?? Strings.DeviceCommandFailed(command, status))
    {
        Command = command;
        Status = status;
    }
}
