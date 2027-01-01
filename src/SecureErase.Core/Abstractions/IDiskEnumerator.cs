namespace SecureErase.Core;

/// <summary>
/// Enumerates physical disks. Read-only: opens devices with access 0 (or read) and never modifies anything.
/// Implemented by the Windows native layer; faked in tests.
/// </summary>
public interface IDiskEnumerator
{
    /// <summary>
    /// Returns a fresh snapshot of every physical disk, ordered by <see cref="DiskInfo.Index"/>, with all safety flags
    /// (system/boot/pagefile/executable) and volumes populated. A disk whose properties cannot be fully queried is still
    /// returned with the unknown parts left at their defaults (null / empty / Unknown).
    /// SAFETY RULE: when the volume-to-disk mapping needed to compute a safety flag fails for a disk, the flag must be
    /// set to TRUE (fail closed), never left false.
    /// </summary>
    /// <exception cref="Win32IoException">Enumeration as a whole failed (e.g. not elevated).</exception>
    IReadOnlyList<DiskInfo> GetDisks();

    /// <summary>Returns a fresh snapshot of one disk, or null when no such physical drive exists now.
    /// Used to re-validate identity immediately before destruction.</summary>
    DiskInfo? GetDisk(int index);
}

/// <summary>Facts about the running OS / process that influence planning and safety.</summary>
public interface IPlatformEnvironment
{
    /// <summary>True when running in Windows PE (where ATA Security / NVMe Format pass-through is permitted).</summary>
    bool IsWindowsPE { get; }

    /// <summary>True when the process token is elevated (administrator).</summary>
    bool IsElevated { get; }

    /// <summary>OS version (major.minor.build), e.g. 10.0.22631. Build &gt;= 22000 means Windows 11.</summary>
    Version OSVersion { get; }
}
