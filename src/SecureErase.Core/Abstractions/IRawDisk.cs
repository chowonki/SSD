using System.Runtime.InteropServices;

namespace SecureErase.Core;

/// <summary>
/// Unbuffered, synchronous, sector-aligned access to a whole physical disk. Abstracted so the overwrite engine can be
/// unit tested against an in-memory fake.
/// <para>Alignment contract (identical to Windows FILE_FLAG_NO_BUFFERING):</para>
/// <list type="bullet">
/// <item><c>offset</c> and <c>buffer.Length</c> must be multiples of <see cref="LogicalSectorSize"/>, and
/// <c>offset + buffer.Length &lt;= Length</c>; violations throw <see cref="ArgumentException"/>.</item>
/// <item>The memory behind <c>buffer</c> must be aligned to <see cref="PhysicalSectorSize"/>; use
/// <see cref="AlignedBuffer"/>. Implementations may throw <see cref="ArgumentException"/> for misaligned buffers.</item>
/// </list>
/// <para>Instances are not thread-safe. The instance is owned by its <see cref="IDiskSession"/>.</para>
/// </summary>
public interface IRawDisk : IDisposable
{
    /// <summary>Disk length in bytes. Normally a multiple of <see cref="LogicalSectorSize"/>.</summary>
    long Length { get; }

    /// <summary>Logical sector size in bytes (offset/length granularity).</summary>
    int LogicalSectorSize { get; }

    /// <summary>Physical sector size in bytes (buffer alignment), &gt;= <see cref="LogicalSectorSize"/>.</summary>
    int PhysicalSectorSize { get; }

    /// <summary>Reads exactly <c>buffer.Length</c> bytes at <paramref name="offset"/>. A short read is an error.</summary>
    /// <exception cref="Win32IoException">The read failed or was short (Win32 code and offset attached).</exception>
    void ReadAt(long offset, Span<byte> buffer);

    /// <summary>Writes exactly <c>buffer.Length</c> bytes at <paramref name="offset"/>. A short write is an error:
    /// success means the OS accepted ALL bytes.</summary>
    /// <exception cref="Win32IoException">The write failed or was short (Win32 code and offset attached).</exception>
    /// <exception cref="InvalidOperationException">The owning session is not exclusive.</exception>
    void WriteAt(long offset, ReadOnlySpan<byte> buffer);

    /// <summary>Flushes OS and device write caches (FlushFileBuffers). Must succeed for a pass to count as completed.</summary>
    /// <exception cref="Win32IoException">The flush failed.</exception>
    void Flush();

    /// <summary>
    /// Issues a TRIM (IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, DeviceDsmAction_Trim, flag TRIM_NOT_FS_ALLOCATED) for
    /// one explicit range. <paramref name="offset"/> and <paramref name="length"/> are in bytes, multiples of
    /// <see cref="LogicalSectorSize"/>, length &gt; 0, range within the disk. The ENGINE splits the whole disk into
    /// ranges (at most 1 GiB each) and calls this repeatedly, so progress and cancellation work.
    /// TRIM is a hint: success only means the OS accepted the request.
    /// </summary>
    /// <exception cref="Win32IoException">Rejected; codes 1 and 50 mean "not supported".</exception>
    /// <exception cref="InvalidOperationException">The owning session is not exclusive.</exception>
    void TrimRange(long offset, long length);
}

/// <summary>
/// Native memory block aligned for unbuffered I/O. Zero-initialized. Not thread-safe. Must be disposed.
/// </summary>
public sealed unsafe class AlignedBuffer : IDisposable
{
    private void* _pointer;

    /// <summary>Length in bytes.</summary>
    public int Length { get; }

    /// <summary>Alignment in bytes (power of two).</summary>
    public int Alignment { get; }

    /// <summary>Allocates <paramref name="length"/> zeroed bytes aligned to <paramref name="alignment"/>
    /// (power of two; pass <c>Math.Max(4096, physicalSectorSize)</c>).</summary>
    public AlignedBuffer(int length, int alignment = 4096)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        if (alignment <= 0 || (alignment & (alignment - 1)) != 0)
            throw new ArgumentOutOfRangeException(nameof(alignment), "Alignment must be a power of two.");
        Length = length;
        Alignment = alignment;
        _pointer = NativeMemory.AlignedAlloc((nuint)length, (nuint)alignment);
        NativeMemory.Clear(_pointer, (nuint)length);
    }

    /// <summary>The whole buffer.</summary>
    /// <exception cref="ObjectDisposedException">After disposal.</exception>
    public Span<byte> Span
    {
        get
        {
            ObjectDisposedException.ThrowIf(_pointer == null, this);
            return new Span<byte>(_pointer, Length);
        }
    }

    /// <summary>Address of the first byte (for P/Invoke).</summary>
    public IntPtr Pointer
    {
        get
        {
            ObjectDisposedException.ThrowIf(_pointer == null, this);
            return (IntPtr)_pointer;
        }
    }

    /// <summary>True when the memory behind <paramref name="span"/> starts at a multiple of <paramref name="alignment"/>.</summary>
    public static bool IsAligned(ReadOnlySpan<byte> span, int alignment)
    {
        fixed (byte* p = span)
        {
            return span.IsEmpty || ((nuint)p % (nuint)alignment) == 0;
        }
    }

    public void Dispose()
    {
        if (_pointer != null)
        {
            NativeMemory.AlignedFree(_pointer);
            _pointer = null;
        }
        GC.SuppressFinalize(this);
    }

    ~AlignedBuffer()
    {
        if (_pointer != null) NativeMemory.AlignedFree(_pointer);
    }
}
