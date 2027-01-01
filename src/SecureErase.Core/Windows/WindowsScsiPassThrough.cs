using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace SecureErase.Core;

/// <summary>
/// Literal IOCTL_SCSI_PASS_THROUGH transport with a 32-byte sense buffer. Buffer layout:
/// SCSI_PASS_THROUGH (56) | sense (32) | data. One DeviceIoControl per command, no retries, no interpretation.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class WindowsScsiPassThrough : IScsiPassThrough
{
    internal const int SenseLength = 32;
    internal const int SenseOffset = NativeMethods.SizeOfScsiPassThrough; // 56
    internal const int DataOffset = SenseOffset + SenseLength; // 88 (multiple of 8)

    private readonly SafeFileHandle _disk;

    public WindowsScsiPassThrough(SafeFileHandle disk)
    {
        ArgumentNullException.ThrowIfNull(disk);
        _disk = disk;
    }

    public ScsiCommandResult Execute(ScsiCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);
        ObjectDisposedException.ThrowIf(_disk.IsClosed, this);
        if (command.Cdb is null || command.Cdb.Length is not (6 or 10 or 12 or 16))
            throw new ArgumentException("The CDB must be 6, 10, 12 or 16 bytes long.", nameof(command));
        if (command.TimeoutSeconds <= 0)
            throw new ArgumentException("TimeoutSeconds must be > 0.", nameof(command));

        int dataLength = command.Direction switch
        {
            DataDirection.In => command.DataInLength,
            DataDirection.Out => command.DataOut?.Length ?? 0,
            _ => 0,
        };
        if (command.Direction != DataDirection.None && dataLength <= 0)
            throw new ArgumentException("A data command needs a positive data length.", nameof(command));
        if (command.Direction == DataDirection.None && (command.DataOut is { Length: > 0 } || command.DataInLength != 0))
            throw new ArgumentException("A non-data command must not carry data.", nameof(command));
        if (command.Direction == DataDirection.In && command.DataOut is { Length: > 0 })
            throw new ArgumentException("A data-in command must not carry DataOut.", nameof(command));

        int total = DataOffset + dataLength;
        byte* buffer = (byte*)NativeMemory.AllocZeroed((nuint)total);
        try
        {
            var spt = (NativeMethods.SCSI_PASS_THROUGH*)buffer;
            spt->Length = NativeMethods.SizeOfScsiPassThrough;
            spt->CdbLength = (byte)command.Cdb.Length;
            spt->SenseInfoLength = SenseLength;
            spt->DataIn = command.Direction switch
            {
                DataDirection.In => NativeMethods.SCSI_IOCTL_DATA_IN,
                DataDirection.Out => NativeMethods.SCSI_IOCTL_DATA_OUT,
                _ => NativeMethods.SCSI_IOCTL_DATA_UNSPECIFIED,
            };
            spt->DataTransferLength = (uint)dataLength;
            // The port driver rejects larger values with ERROR_INVALID_PARAMETER (see PassThroughLimits).
            spt->TimeOutValue = (uint)PassThroughLimits.ClampTimeout(command.TimeoutSeconds);
            spt->DataBufferOffset = dataLength > 0 ? (ulong)DataOffset : 0;
            spt->SenseInfoOffset = SenseOffset;
            command.Cdb.AsSpan().CopyTo(new Span<byte>(spt->Cdb, 16));

            if (command.Direction == DataDirection.Out)
                command.DataOut.AsSpan().CopyTo(new Span<byte>(buffer + DataOffset, dataLength));

            int error = NativeMethods.Ioctl(_disk, NativeMethods.IOCTL_SCSI_PASS_THROUGH, buffer, total, buffer, total, out uint returned);
            if (error != 0)
                return new ScsiCommandResult { Win32Error = error };
            if (returned < NativeMethods.SizeOfScsiPassThrough)
                return new ScsiCommandResult { Win32Error = Win32IoException.ErrorInvalidData }; // header not returned: status unknown

            int senseLength = Math.Min(spt->SenseInfoLength, (byte)SenseLength);
            senseLength = (int)Math.Min(senseLength, Math.Max(0, (long)returned - SenseOffset));
            byte[] sense = new ReadOnlySpan<byte>(buffer + SenseOffset, senseLength).ToArray();

            byte[] dataIn = [];
            if (command.Direction == DataDirection.In)
            {
                long copiedBack = Math.Max(0, (long)returned - DataOffset);
                int available = (int)Math.Min(Math.Min(spt->DataTransferLength, (uint)dataLength), copiedBack);
                dataIn = new ReadOnlySpan<byte>(buffer + DataOffset, available).ToArray();
            }

            return new ScsiCommandResult
            {
                Win32Error = 0,
                ScsiStatus = spt->ScsiStatus,
                Sense = sense,
                DataIn = dataIn,
            };
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }
}
