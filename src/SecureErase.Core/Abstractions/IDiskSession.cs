namespace SecureErase.Core;

/// <summary>Options for opening an exclusive session.</summary>
public sealed record DiskSessionOptions
{
    /// <summary>How many times FSCTL_LOCK_VOLUME is attempted per volume (&gt;= 1).</summary>
    public int LockRetryCount { get; init; } = 10;
    /// <summary>Delay between lock attempts.</summary>
    public TimeSpan LockRetryDelay { get; init; } = TimeSpan.FromMilliseconds(500);
    /// <summary>When a volume cannot be locked, dismount it anyway instead of failing. Default false.</summary>
    public bool ForceDismount { get; init; }
}

/// <summary>
/// An open physical disk together with the (optionally) locked + dismounted volumes on it. Disposing the session
/// releases everything in the right order (disk handle, then volume handles, which unlocks the volumes).
/// <para>Two kinds exist:</para>
/// <list type="bullet">
/// <item><b>Query session</b> (<see cref="IsExclusive"/> = false): the disk is opened shared, no volume is touched.
/// Only read-only operations are allowed: <see cref="IRawDisk.ReadAt"/>, IDENTIFY / log-page queries. The engine must
/// not send state-changing commands through a query session; <see cref="IRawDisk.WriteAt"/>,
/// <see cref="IRawDisk.TrimRange"/>, <see cref="ReinitializeMedia"/> and <see cref="DeleteDriveLayout"/> throw
/// <see cref="InvalidOperationException"/>.</item>
/// <item><b>Exclusive session</b>: every volume with an extent on the disk was locked (FSCTL_LOCK_VOLUME) and
/// dismounted (FSCTL_DISMOUNT_VOLUME) and stays locked until disposal; the disk is opened read/write with
/// FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH.</item>
/// </list>
/// Not thread-safe.
/// </summary>
public interface IDiskSession : IDisposable
{
    /// <summary>The snapshot the session was opened for.</summary>
    DiskInfo Disk { get; }

    /// <summary>True when volumes are locked and destructive operations are allowed.</summary>
    bool IsExclusive { get; }

    /// <summary>Raw sector access. Owned by the session (do not dispose separately).</summary>
    IRawDisk RawDisk { get; }

    /// <summary>NVMe access; null when <see cref="DiskInfo.BusType"/> is not <see cref="BusType.Nvme"/>.</summary>
    INvmeDevice? Nvme { get; }

    /// <summary>ATA pass-through on the disk handle (always present; the IOCTL simply fails on non-ATA stacks).</summary>
    IAtaPassThrough Ata { get; }

    /// <summary>SCSI pass-through on the disk handle (always present).</summary>
    IScsiPassThrough Scsi { get; }

    /// <summary>Issues IOCTL_STORAGE_REINITIALIZE_MEDIA (0x002D9640). <paramref name="options"/> null = NULL input
    /// buffer (legacy form); otherwise a 16-byte STORAGE_REINITIALIZE_MEDIA with Version = Size = 16.
    /// A successful return carries NO guarantee that data was erased.</summary>
    /// <exception cref="InvalidOperationException">Session is not exclusive.</exception>
    Win32Result ReinitializeMedia(ReinitializeMediaOptions? options);

    /// <summary>Issues IOCTL_DISK_DELETE_DRIVE_LAYOUT (removes the MBR boot signature only; GPT structures must be
    /// zeroed by writing).</summary>
    /// <exception cref="InvalidOperationException">Session is not exclusive.</exception>
    Win32Result DeleteDriveLayout();

    /// <summary>Issues IOCTL_DISK_UPDATE_PROPERTIES so Windows re-reads the (now empty) partition table.</summary>
    Win32Result UpdateProperties();
}

/// <summary>Opens <see cref="IDiskSession"/>s. Implemented by the Windows native layer; faked in tests.</summary>
public interface IDiskSessionFactory
{
    /// <summary>Opens a non-exclusive query session (disk opened GENERIC_READ|GENERIC_WRITE with full sharing, because
    /// pass-through IOCTLs require read/write access; no volume is locked, nothing is modified).</summary>
    /// <exception cref="Win32IoException">The disk could not be opened.</exception>
    IDiskSession OpenForQuery(DiskInfo disk);

    /// <summary>
    /// Opens an exclusive session: for every volume in <see cref="DiskInfo.Volumes"/> (plus any volume found by a fresh
    /// extent query) open the volume, lock it (with retries), dismount it, keep the handle; then open the disk.
    /// Each step is recorded in <paramref name="log"/> (steps <c>volume.lock</c>, <c>volume.dismount</c>, <c>disk.open</c>)
    /// with its Win32 code. If anything fails, everything acquired so far is released and the exception is thrown:
    /// the disk content is guaranteed untouched.
    /// </summary>
    /// <exception cref="VolumeLockException">A volume could not be locked (and <see cref="DiskSessionOptions.ForceDismount"/>
    /// is false) or dismounted.</exception>
    /// <exception cref="Win32IoException">The disk could not be opened.</exception>
    IDiskSession OpenExclusive(DiskInfo disk, DiskSessionOptions options, IEraseLog log);
}
