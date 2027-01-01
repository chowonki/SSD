using System.Numerics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace SecureErase.Core;

/// <summary>
/// Unbuffered, synchronous, sector-aligned access to a physical disk handle opened with FILE_FLAG_NO_BUFFERING.
/// The handle is owned by the session; disposing this object only releases its own bounce buffer.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class WindowsRawDisk : IRawDisk
{
    private readonly SafeFileHandle _disk;
    private readonly bool _writable;
    private readonly int _bufferAlignment;
    private void* _bounce;
    private int _bounceLength;
    private bool _disposed;

    public WindowsRawDisk(SafeFileHandle disk, long length, int logicalSectorSize, int physicalSectorSize, bool writable)
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(logicalSectorSize);
        if (physicalSectorSize < logicalSectorSize) physicalSectorSize = logicalSectorSize;

        _disk = disk;
        Length = length;
        LogicalSectorSize = logicalSectorSize;
        PhysicalSectorSize = physicalSectorSize;
        _writable = writable;
        _bufferAlignment = BitOperations.IsPow2(physicalSectorSize) ? Math.Max(4096, physicalSectorSize) : 4096;
    }

    public long Length { get; }
    public int LogicalSectorSize { get; }
    public int PhysicalSectorSize { get; }

    public void ReadAt(long offset, Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed || _disk.IsClosed, this);
        ValidateRange(offset, buffer.Length);
        if (buffer.IsEmpty) return;

        if (IsBufferAligned(buffer))
        {
            fixed (byte* p = buffer) ReadCore(offset, p, buffer.Length);
        }
        else
        {
            byte* bounce = GetBounce(buffer.Length);
            ReadCore(offset, bounce, buffer.Length);
            new ReadOnlySpan<byte>(bounce, buffer.Length).CopyTo(buffer);
        }
    }

    public void WriteAt(long offset, ReadOnlySpan<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed || _disk.IsClosed, this);
        EnsureWritable();
        ValidateRange(offset, buffer.Length);
        if (buffer.IsEmpty) return;

        if (IsBufferAligned(buffer))
        {
            fixed (byte* p = buffer) WriteCore(offset, p, buffer.Length);
        }
        else
        {
            byte* bounce = GetBounce(buffer.Length);
            buffer.CopyTo(new Span<byte>(bounce, buffer.Length));
            WriteCore(offset, bounce, buffer.Length);
        }
    }

    public void Flush()
    {
        ObjectDisposedException.ThrowIf(_disposed || _disk.IsClosed, this);
        if (!NativeMethods.FlushFileBuffers(_disk))
            throw new Win32IoException("FlushFileBuffers", LastError());
    }

    public void TrimRange(long offset, long length)
    {
        ObjectDisposedException.ThrowIf(_disposed || _disk.IsClosed, this);
        EnsureWritable();
        if (length <= 0)
            throw new ArgumentException("TRIM length must be > 0.", nameof(length));
        if (offset < 0 || offset % LogicalSectorSize != 0)
            throw new ArgumentException("TRIM offset must be a non-negative multiple of the logical sector size.", nameof(offset));
        if (length % LogicalSectorSize != 0)
            throw new ArgumentException("TRIM length must be a multiple of the logical sector size.", nameof(length));
        if (offset > Length - length)
            throw new ArgumentException("TRIM range exceeds the disk length.", nameof(length));

        // DEVICE_MANAGE_DATA_SET_ATTRIBUTES (28 bytes) | 4 bytes padding | one DEVICE_DATA_SET_RANGE (16 bytes) at offset 32.
        const int rangesOffset = 32;
        const int total = rangesOffset + NativeMethods.SizeOfDeviceDataSetRange;
        byte* buffer = stackalloc byte[total];
        new Span<byte>(buffer, total).Clear();

        var dsm = (NativeMethods.DEVICE_MANAGE_DATA_SET_ATTRIBUTES*)buffer;
        dsm->Size = NativeMethods.SizeOfDeviceManageDataSetAttributes;
        dsm->Action = NativeMethods.DeviceDsmAction_Trim;
        dsm->Flags = NativeMethods.DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED;
        dsm->ParameterBlockOffset = 0;
        dsm->ParameterBlockLength = 0;
        dsm->DataSetRangesOffset = rangesOffset;
        dsm->DataSetRangesLength = NativeMethods.SizeOfDeviceDataSetRange;

        var range = (NativeMethods.DEVICE_DATA_SET_RANGE*)(buffer + rangesOffset);
        range->StartingOffset = offset;
        range->LengthInBytes = (ulong)length;

        int error = NativeMethods.Ioctl(_disk, NativeMethods.IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, buffer, total, null, 0, out _);
        if (error != 0)
            throw new Win32IoException("IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES", error, offset: offset);
    }

    public void Dispose()
    {
        _disposed = true;
        if (_bounce != null)
        {
            NativeMemory.AlignedFree(_bounce);
            _bounce = null;
            _bounceLength = 0;
        }
        GC.SuppressFinalize(this);
    }

    ~WindowsRawDisk()
    {
        if (_bounce != null) NativeMemory.AlignedFree(_bounce);
    }

    // ---- internals ------------------------------------------------------------------------------------------------

    private void EnsureWritable()
    {
        if (!_writable)
            throw new InvalidOperationException("The disk session is not exclusive; destructive operations are not allowed.");
    }

    private void ValidateRange(long offset, int count)
    {
        if (offset < 0 || offset % LogicalSectorSize != 0)
            throw new ArgumentException("The offset must be a non-negative multiple of the logical sector size.", nameof(offset));
        if (count % LogicalSectorSize != 0)
            throw new ArgumentException("The buffer length must be a multiple of the logical sector size.", "buffer");
        if (offset > Length - count)
            throw new ArgumentException("The range exceeds the disk length.", "buffer");
    }

    private bool IsBufferAligned(ReadOnlySpan<byte> buffer)
    {
        int required = BitOperations.IsPow2(PhysicalSectorSize) ? PhysicalSectorSize : _bufferAlignment;
        return AlignedBuffer.IsAligned(buffer, required);
    }

    private byte* GetBounce(int length)
    {
        if (_bounce == null || _bounceLength < length)
        {
            if (_bounce != null)
            {
                NativeMemory.AlignedFree(_bounce);
                _bounce = null;
                _bounceLength = 0;
            }
            _bounce = NativeMemory.AlignedAlloc((nuint)length, (nuint)_bufferAlignment);
            _bounceLength = length;
        }
        return (byte*)_bounce;
    }

    private void ReadCore(long offset, byte* buffer, int count)
    {
        NativeOverlapped overlapped = default;
        overlapped.OffsetLow = unchecked((int)(offset & 0xFFFFFFFF));
        overlapped.OffsetHigh = (int)(offset >> 32);
        if (!NativeMethods.ReadFile(_disk, buffer, (uint)count, out uint read, &overlapped))
            throw new Win32IoException("ReadFile", LastError(), offset: offset);
        if (read != (uint)count)
            throw new Win32IoException("ReadFile", Win32IoException.ErrorReadFault, offset: offset); // short read
    }

    private void WriteCore(long offset, byte* buffer, int count)
    {
        NativeOverlapped overlapped = default;
        overlapped.OffsetLow = unchecked((int)(offset & 0xFFFFFFFF));
        overlapped.OffsetHigh = (int)(offset >> 32);
        if (!NativeMethods.WriteFile(_disk, buffer, (uint)count, out uint written, &overlapped))
            throw new Win32IoException("WriteFile", LastError(), offset: offset);
        if (written != (uint)count)
            throw new Win32IoException("WriteFile", Win32IoException.ErrorWriteFault, offset: offset); // short write
    }

    private static int LastError()
    {
        int error = Marshal.GetLastPInvokeError();
        return error != 0 ? error : Win32IoException.ErrorGenFailure;
    }
}
