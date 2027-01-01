using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace SecureErase.Core;

/// <summary>
/// Literal IOCTL_ATA_PASS_THROUGH transport. One DeviceIoControl per command, no retries, no interpretation of the
/// returned registers.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class WindowsAtaPassThrough : IAtaPassThrough
{
    /// <summary>Offset of the data area: sizeof(ATA_PASS_THROUGH_EX) rounded up to the next multiple of 8 above the
    /// customary 4-byte filler, so the data satisfies any adapter alignment mask up to 7.</summary>
    internal const int DataOffset = 56;

    private readonly SafeFileHandle _disk;

    public WindowsAtaPassThrough(SafeFileHandle disk)
    {
        ArgumentNullException.ThrowIfNull(disk);
        _disk = disk;
    }

    public AtaCommandResult Execute(AtaCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);
        ObjectDisposedException.ThrowIf(_disk.IsClosed, this);
        if (command.TimeoutSeconds <= 0)
            throw new ArgumentException("TimeoutSeconds must be > 0.", nameof(command));

        int dataLength = command.Direction switch
        {
            DataDirection.In => command.DataInLength,
            DataDirection.Out => command.DataOut?.Length ?? 0,
            _ => 0,
        };
        if (command.Direction != DataDirection.None && (dataLength <= 0 || dataLength % 512 != 0))
            throw new ArgumentException("ATA data length must be a positive multiple of 512.", nameof(command));
        if (command.Direction == DataDirection.None && (command.DataOut is { Length: > 0 } || command.DataInLength != 0))
            throw new ArgumentException("A non-data command must not carry data.", nameof(command));
        if (command.Direction == DataDirection.In && command.DataOut is { Length: > 0 })
            throw new ArgumentException("A data-in command must not carry DataOut.", nameof(command));

        int total = DataOffset + dataLength;
        byte* buffer = (byte*)NativeMemory.AllocZeroed((nuint)total);
        try
        {
            var apt = (NativeMethods.ATA_PASS_THROUGH_EX*)buffer;
            apt->Length = NativeMethods.SizeOfAtaPassThroughEx;
            ushort flags = NativeMethods.ATA_FLAGS_DRDY_REQUIRED;
            if (command.Direction == DataDirection.In) flags |= NativeMethods.ATA_FLAGS_DATA_IN;
            if (command.Direction == DataDirection.Out) flags |= NativeMethods.ATA_FLAGS_DATA_OUT;
            if (command.Is48Bit) flags |= NativeMethods.ATA_FLAGS_48BIT_COMMAND;
            apt->AtaFlags = flags;
            apt->DataTransferLength = (uint)dataLength;
            // The port driver rejects larger values with ERROR_INVALID_PARAMETER (see PassThroughLimits).
            apt->TimeOutValue = (uint)PassThroughLimits.ClampTimeout(command.TimeoutSeconds);
            apt->DataBufferOffset = DataOffset;

            // CurrentTaskFile = {Features 7:0, Count 7:0, LBA 7:0, LBA 15:8, LBA 23:16, Device, Command, 0}
            apt->CurrentTaskFile[0] = (byte)command.Features;
            apt->CurrentTaskFile[1] = (byte)command.Count;
            apt->CurrentTaskFile[2] = (byte)command.Lba;
            apt->CurrentTaskFile[3] = (byte)(command.Lba >> 8);
            apt->CurrentTaskFile[4] = (byte)(command.Lba >> 16);
            apt->CurrentTaskFile[5] = command.Device;
            apt->CurrentTaskFile[6] = command.Command;
            if (command.Is48Bit)
            {
                // PreviousTaskFile = {Features 15:8, Count 15:8, LBA 31:24, LBA 39:32, LBA 47:40, 0, 0, 0}
                apt->PreviousTaskFile[0] = (byte)(command.Features >> 8);
                apt->PreviousTaskFile[1] = (byte)(command.Count >> 8);
                apt->PreviousTaskFile[2] = (byte)(command.Lba >> 24);
                apt->PreviousTaskFile[3] = (byte)(command.Lba >> 32);
                apt->PreviousTaskFile[4] = (byte)(command.Lba >> 40);
            }

            if (command.Direction == DataDirection.Out)
                command.DataOut.AsSpan().CopyTo(new Span<byte>(buffer + DataOffset, dataLength));

            int error = NativeMethods.Ioctl(_disk, NativeMethods.IOCTL_ATA_PASS_THROUGH, buffer, total, buffer, total, out uint returned);
            if (error != 0)
                return new AtaCommandResult { Win32Error = error };

            // The driver must at least have written the header back; otherwise the registers are not trustworthy.
            bool registersValid = returned >= NativeMethods.SizeOfAtaPassThroughEx;

            ushort count = apt->CurrentTaskFile[1];
            ulong lba = apt->CurrentTaskFile[2] | ((ulong)apt->CurrentTaskFile[3] << 8) | ((ulong)apt->CurrentTaskFile[4] << 16);
            if (command.Is48Bit)
            {
                count |= (ushort)(apt->PreviousTaskFile[1] << 8);
                lba |= ((ulong)apt->PreviousTaskFile[2] << 24) | ((ulong)apt->PreviousTaskFile[3] << 32) | ((ulong)apt->PreviousTaskFile[4] << 40);
            }

            byte[] dataIn = [];
            if (command.Direction == DataDirection.In && registersValid)
            {
                // DataTransferLength is updated by the driver on underrun; never report more than was transferred
                // and never more than the driver actually copied back.
                long copiedBack = Math.Max(0, (long)returned - DataOffset);
                int available = (int)Math.Min(Math.Min(apt->DataTransferLength, (uint)dataLength), copiedBack);
                dataIn = new ReadOnlySpan<byte>(buffer + DataOffset, available).ToArray();
            }

            return new AtaCommandResult
            {
                Win32Error = 0,
                RegistersValid = registersValid,
                Status = apt->CurrentTaskFile[6],
                Error = apt->CurrentTaskFile[0],
                Count = count,
                Lba = lba,
                Device = apt->CurrentTaskFile[5],
                HighOrderValid = command.Is48Bit && registersValid,
                DataIn = dataIn,
            };
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }
}
