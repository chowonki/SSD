using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SecureErase.Core;

/// <summary>
/// P/Invoke declarations, IOCTL codes and native structure layouts (Windows 10/11 x64) used by the Windows native layer.
/// The declarations themselves are inert data/metadata, so this type loads on any OS; the imported functions must only
/// be CALLED when <see cref="OperatingSystem.IsWindows()"/> is true (all callers are [SupportedOSPlatform("windows")]).
/// </summary>
internal static unsafe partial class NativeMethods
{
    // ---- CTL_CODE -------------------------------------------------------------------------------------------------

    internal const uint FILE_DEVICE_CONTROLLER = 0x04;
    internal const uint FILE_DEVICE_DISK = 0x07;
    internal const uint FILE_DEVICE_FILE_SYSTEM = 0x09;
    internal const uint FILE_DEVICE_MASS_STORAGE = 0x2D;
    internal const uint IOCTL_VOLUME_BASE = 0x56;

    internal const uint METHOD_BUFFERED = 0;
    internal const uint FILE_ANY_ACCESS = 0;
    internal const uint FILE_READ_ACCESS = 1;
    internal const uint FILE_WRITE_ACCESS = 2;

    /// <summary>winioctl.h CTL_CODE macro.</summary>
    internal static uint CtlCode(uint deviceType, uint function, uint method, uint access) =>
        (deviceType << 16) | (access << 14) | (function << 2) | method;

    // Storage
    internal static readonly uint IOCTL_STORAGE_GET_HOTPLUG_INFO = CtlCode(FILE_DEVICE_MASS_STORAGE, 0x0305, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x002D0C14
    internal static readonly uint IOCTL_STORAGE_GET_DEVICE_NUMBER = CtlCode(FILE_DEVICE_MASS_STORAGE, 0x0420, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x002D1080
    internal static readonly uint IOCTL_STORAGE_PROTOCOL_COMMAND = CtlCode(FILE_DEVICE_MASS_STORAGE, 0x04F0, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS); // 0x002DD3C0
    internal static readonly uint IOCTL_STORAGE_QUERY_PROPERTY = CtlCode(FILE_DEVICE_MASS_STORAGE, 0x0500, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x002D1400
    internal static readonly uint IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES = CtlCode(FILE_DEVICE_MASS_STORAGE, 0x0501, METHOD_BUFFERED, FILE_WRITE_ACCESS); // 0x002D9404
    internal static readonly uint IOCTL_STORAGE_REINITIALIZE_MEDIA = CtlCode(FILE_DEVICE_MASS_STORAGE, 0x0590, METHOD_BUFFERED, FILE_WRITE_ACCESS); // 0x002D9640

    // Disk
    internal static readonly uint IOCTL_DISK_IS_WRITABLE = CtlCode(FILE_DEVICE_DISK, 0x0009, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x00070024
    internal static readonly uint IOCTL_DISK_GET_DRIVE_LAYOUT_EX = CtlCode(FILE_DEVICE_DISK, 0x0014, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x00070050
    internal static readonly uint IOCTL_DISK_GET_LENGTH_INFO = CtlCode(FILE_DEVICE_DISK, 0x0017, METHOD_BUFFERED, FILE_READ_ACCESS); // 0x0007405C
    internal static readonly uint IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = CtlCode(FILE_DEVICE_DISK, 0x0028, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x000700A0
    internal static readonly uint IOCTL_DISK_GET_DISK_ATTRIBUTES = CtlCode(FILE_DEVICE_DISK, 0x003C, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x000700F0
    internal static readonly uint IOCTL_DISK_IS_CLUSTERED = CtlCode(FILE_DEVICE_DISK, 0x003E, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x000700F8
    internal static readonly uint IOCTL_DISK_DELETE_DRIVE_LAYOUT = CtlCode(FILE_DEVICE_DISK, 0x0040, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS); // 0x0007C100
    internal static readonly uint IOCTL_DISK_UPDATE_PROPERTIES = CtlCode(FILE_DEVICE_DISK, 0x0050, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x00070140

    // File system / volume
    internal static readonly uint FSCTL_LOCK_VOLUME = CtlCode(FILE_DEVICE_FILE_SYSTEM, 6, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x00090018
    internal static readonly uint FSCTL_UNLOCK_VOLUME = CtlCode(FILE_DEVICE_FILE_SYSTEM, 7, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x0009001C
    internal static readonly uint FSCTL_DISMOUNT_VOLUME = CtlCode(FILE_DEVICE_FILE_SYSTEM, 8, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x00090020
    internal static readonly uint IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = CtlCode(IOCTL_VOLUME_BASE, 0, METHOD_BUFFERED, FILE_ANY_ACCESS); // 0x00560000

    // Pass-through
    internal static readonly uint IOCTL_SCSI_PASS_THROUGH = CtlCode(FILE_DEVICE_CONTROLLER, 0x0401, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS); // 0x0004D004
    internal static readonly uint IOCTL_ATA_PASS_THROUGH = CtlCode(FILE_DEVICE_CONTROLLER, 0x040B, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS); // 0x0004D02C

    // ---- CreateFile constants ---------------------------------------------------------------------------------------

    internal const uint GENERIC_READ = 0x80000000;
    internal const uint GENERIC_WRITE = 0x40000000;
    internal const uint FILE_SHARE_READ = 0x1;
    internal const uint FILE_SHARE_WRITE = 0x2;
    internal const uint OPEN_EXISTING = 3;
    internal const uint FILE_FLAG_NO_BUFFERING = 0x20000000;
    internal const uint FILE_FLAG_WRITE_THROUGH = 0x80000000;
    internal const uint SEM_FAILCRITICALERRORS = 0x0001;

    internal const uint DRIVE_REMOTE = 4;
    internal const uint DRIVE_CDROM = 5;
    internal const uint DRIVE_RAMDISK = 6;

    // ---- storage property / protocol constants ----------------------------------------------------------------------

    internal const uint StorageDeviceProperty = 0;
    internal const uint StorageAccessAlignmentProperty = 6;
    internal const uint StorageDeviceSeekPenaltyProperty = 7;
    internal const uint StorageDeviceTrimProperty = 8;
    internal const uint StorageAdapterProtocolSpecificProperty = 49;
    internal const uint StorageDeviceProtocolSpecificProperty = 50;
    internal const uint PropertyStandardQuery = 0;

    internal const uint ProtocolTypeNvme = 3;
    internal const uint NVMeDataTypeIdentify = 1;
    internal const uint NVMeDataTypeLogPage = 2;
    internal const uint NVME_IDENTIFY_CNS_SPECIFIC_NAMESPACE = 0;
    internal const uint NVME_IDENTIFY_CNS_CONTROLLER = 1;
    internal const int NVME_IDENTIFY_SIZE = 4096;

    internal const uint STORAGE_PROTOCOL_STRUCTURE_VERSION = 1;
    internal const uint STORAGE_PROTOCOL_COMMAND_FLAG_ADAPTER_REQUEST = 0x80000000;
    internal const uint STORAGE_PROTOCOL_COMMAND_LENGTH_NVME = 0x40;
    internal const uint STORAGE_PROTOCOL_SPECIFIC_NVME_ADMIN_COMMAND = 0x01;
    internal const int NvmeErrorInfoLength = 64; // sizeof(NVME_ERROR_INFO_LOG)

    internal const uint DeviceDsmAction_Trim = 1;
    internal const uint DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED = 0x80000000;

    internal const ulong DISK_ATTRIBUTE_OFFLINE = 1;
    internal const ulong DISK_ATTRIBUTE_READ_ONLY = 2;

    internal const uint PARTITION_STYLE_MBR = 0;
    internal const uint PARTITION_STYLE_GPT = 1;
    internal const uint PARTITION_STYLE_RAW = 2;

    internal const ushort ATA_FLAGS_DRDY_REQUIRED = 0x01;
    internal const ushort ATA_FLAGS_DATA_IN = 0x02;
    internal const ushort ATA_FLAGS_DATA_OUT = 0x04;
    internal const ushort ATA_FLAGS_48BIT_COMMAND = 0x08;

    internal const byte SCSI_IOCTL_DATA_OUT = 0;
    internal const byte SCSI_IOCTL_DATA_IN = 1;
    internal const byte SCSI_IOCTL_DATA_UNSPECIFIED = 2;

    // ---- structure sizes (x64) --------------------------------------------------------------------------------------

    internal const int SizeOfStoragePropertyQuery = 12;
    internal const int SizeOfStorageDescriptorHeader = 8;
    internal const int SizeOfStorageDeviceDescriptor = 40;
    internal const int SizeOfStorageAccessAlignmentDescriptor = 28;
    internal const int SizeOfDeviceSeekPenaltyDescriptor = 12;
    internal const int SizeOfDeviceTrimDescriptor = 12;
    internal const int SizeOfStorageHotplugInfo = 8;
    internal const int SizeOfStorageDeviceNumber = 12;
    internal const int SizeOfGetLengthInformation = 8;
    internal const int SizeOfDiskGeometryEx = 40;
    internal const int SizeOfGetDiskAttributes = 16;
    internal const int SizeOfDriveLayoutInformationExHeader = 48; // FIELD_OFFSET(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry)
    internal const int SizeOfPartitionInformationEx = 144;
    internal const int SizeOfVolumeDiskExtentsHeader = 8; // FIELD_OFFSET(VOLUME_DISK_EXTENTS, Extents)
    internal const int SizeOfDiskExtent = 24;
    internal const int SizeOfAtaPassThroughEx = 48;
    internal const int SizeOfScsiPassThrough = 56;
    internal const int SizeOfStorageProtocolSpecificData = 40;
    internal const int SizeOfStorageProtocolDataDescriptor = 48;
    internal const int SizeOfStorageProtocolCommand = 84;
    internal const int OffsetOfStorageProtocolCommandCommand = 80; // FIELD_OFFSET(STORAGE_PROTOCOL_COMMAND, Command)
    internal const int SizeOfNvmeCommand = 64;
    internal const int SizeOfStorageReinitializeMedia = 16;
    internal const int SizeOfDeviceManageDataSetAttributes = 28;
    internal const int SizeOfDeviceDataSetRange = 16;

    // ---- structures -------------------------------------------------------------------------------------------------

    [StructLayout(LayoutKind.Explicit, Size = SizeOfStoragePropertyQuery)]
    internal struct STORAGE_PROPERTY_QUERY
    {
        [FieldOffset(0)] public uint PropertyId;
        [FieldOffset(4)] public uint QueryType;
        [FieldOffset(8)] public byte AdditionalParameters; // [1]; STORAGE_PROTOCOL_SPECIFIC_DATA starts here
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfStorageDescriptorHeader)]
    internal struct STORAGE_DESCRIPTOR_HEADER
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public uint Size;
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfStorageDeviceDescriptor)]
    internal struct STORAGE_DEVICE_DESCRIPTOR
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public uint Size;
        [FieldOffset(8)] public byte DeviceType;
        [FieldOffset(9)] public byte DeviceTypeModifier;
        [FieldOffset(10)] public byte RemovableMedia;
        [FieldOffset(11)] public byte CommandQueueing;
        [FieldOffset(12)] public uint VendorIdOffset;
        [FieldOffset(16)] public uint ProductIdOffset;
        [FieldOffset(20)] public uint ProductRevisionOffset;
        [FieldOffset(24)] public uint SerialNumberOffset;
        [FieldOffset(28)] public uint BusType;
        [FieldOffset(32)] public uint RawPropertiesLength;
        [FieldOffset(36)] public byte RawDeviceProperties; // [1]
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfStorageAccessAlignmentDescriptor)]
    internal struct STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public uint Size;
        [FieldOffset(8)] public uint BytesPerCacheLine;
        [FieldOffset(12)] public uint BytesOffsetForCacheAlignment;
        [FieldOffset(16)] public uint BytesPerLogicalSector;
        [FieldOffset(20)] public uint BytesPerPhysicalSector;
        [FieldOffset(24)] public uint BytesOffsetForSectorAlignment;
    }

    /// <summary>DEVICE_SEEK_PENALTY_DESCRIPTOR (12 bytes).</summary>
    [StructLayout(LayoutKind.Explicit, Size = SizeOfDeviceSeekPenaltyDescriptor)]
    internal struct DEVICE_SEEK_PENALTY_DESCRIPTOR
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public uint Size;
        [FieldOffset(8)] public byte IncursSeekPenalty;
    }

    /// <summary>DEVICE_TRIM_DESCRIPTOR (12 bytes).</summary>
    [StructLayout(LayoutKind.Explicit, Size = SizeOfDeviceTrimDescriptor)]
    internal struct DEVICE_TRIM_DESCRIPTOR
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public uint Size;
        [FieldOffset(8)] public byte TrimEnabled;
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfStorageHotplugInfo)]
    internal struct STORAGE_HOTPLUG_INFO
    {
        [FieldOffset(0)] public uint Size;
        [FieldOffset(4)] public byte MediaRemovable;
        [FieldOffset(5)] public byte MediaHotplug;
        [FieldOffset(6)] public byte DeviceHotplug;
        [FieldOffset(7)] public byte WriteCacheEnableOverride;
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfStorageDeviceNumber)]
    internal struct STORAGE_DEVICE_NUMBER
    {
        [FieldOffset(0)] public uint DeviceType;
        [FieldOffset(4)] public uint DeviceNumber;
        [FieldOffset(8)] public uint PartitionNumber;
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfGetLengthInformation)]
    internal struct GET_LENGTH_INFORMATION
    {
        [FieldOffset(0)] public long Length;
    }

    /// <summary>DISK_GEOMETRY_EX = DISK_GEOMETRY (24) + DiskSize (8) + Data[1] padded to 40.</summary>
    [StructLayout(LayoutKind.Explicit, Size = SizeOfDiskGeometryEx)]
    internal struct DISK_GEOMETRY_EX
    {
        [FieldOffset(0)] public long Cylinders;
        [FieldOffset(8)] public uint MediaType;
        [FieldOffset(12)] public uint TracksPerCylinder;
        [FieldOffset(16)] public uint SectorsPerTrack;
        [FieldOffset(20)] public uint BytesPerSector;
        [FieldOffset(24)] public long DiskSize;
        [FieldOffset(32)] public byte Data; // [1]
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfGetDiskAttributes)]
    internal struct GET_DISK_ATTRIBUTES
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public uint Reserved1;
        [FieldOffset(8)] public ulong Attributes;
    }

    /// <summary>DRIVE_LAYOUT_INFORMATION_EX without the trailing PartitionEntry array (which starts at offset 48).</summary>
    [StructLayout(LayoutKind.Explicit, Size = SizeOfDriveLayoutInformationExHeader)]
    internal struct DRIVE_LAYOUT_INFORMATION_EX_HEADER
    {
        [FieldOffset(0)] public uint PartitionStyle;
        [FieldOffset(4)] public uint PartitionCount;
        [FieldOffset(8)] public uint MbrSignature;
        [FieldOffset(12)] public uint MbrCheckSum;
        [FieldOffset(8)] public Guid GptDiskId;
        [FieldOffset(24)] public long GptStartingUsableOffset;
        [FieldOffset(32)] public long GptUsableLength;
        [FieldOffset(40)] public uint GptMaxPartitionCount;
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfPartitionInformationEx)]
    internal struct PARTITION_INFORMATION_EX
    {
        [FieldOffset(0)] public uint PartitionStyle;
        [FieldOffset(8)] public long StartingOffset;
        [FieldOffset(16)] public long PartitionLength;
        [FieldOffset(24)] public uint PartitionNumber;
        [FieldOffset(28)] public byte RewritePartition;
        [FieldOffset(29)] public byte IsServicePartition;
        // MBR view
        [FieldOffset(32)] public byte MbrPartitionType;
        [FieldOffset(33)] public byte MbrBootIndicator;
        [FieldOffset(34)] public byte MbrRecognizedPartition;
        [FieldOffset(36)] public uint MbrHiddenSectors;
        [FieldOffset(40)] public Guid MbrPartitionId;
        // GPT view
        [FieldOffset(32)] public Guid GptPartitionType;
        [FieldOffset(48)] public Guid GptPartitionId;
        [FieldOffset(64)] public ulong GptAttributes;
        [FieldOffset(72)] public fixed char GptName[36];
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfDiskExtent)]
    internal struct DISK_EXTENT
    {
        [FieldOffset(0)] public uint DiskNumber;
        [FieldOffset(8)] public long StartingOffset;
        [FieldOffset(16)] public long ExtentLength;
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfAtaPassThroughEx)]
    internal struct ATA_PASS_THROUGH_EX
    {
        [FieldOffset(0)] public ushort Length;
        [FieldOffset(2)] public ushort AtaFlags;
        [FieldOffset(4)] public byte PathId;
        [FieldOffset(5)] public byte TargetId;
        [FieldOffset(6)] public byte Lun;
        [FieldOffset(7)] public byte ReservedAsUchar;
        [FieldOffset(8)] public uint DataTransferLength;
        [FieldOffset(12)] public uint TimeOutValue;
        [FieldOffset(16)] public uint ReservedAsUlong;
        [FieldOffset(24)] public ulong DataBufferOffset; // ULONG_PTR
        [FieldOffset(32)] public fixed byte PreviousTaskFile[8];
        [FieldOffset(40)] public fixed byte CurrentTaskFile[8];
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfScsiPassThrough)]
    internal struct SCSI_PASS_THROUGH
    {
        [FieldOffset(0)] public ushort Length;
        [FieldOffset(2)] public byte ScsiStatus;
        [FieldOffset(3)] public byte PathId;
        [FieldOffset(4)] public byte TargetId;
        [FieldOffset(5)] public byte Lun;
        [FieldOffset(6)] public byte CdbLength;
        [FieldOffset(7)] public byte SenseInfoLength;
        [FieldOffset(8)] public byte DataIn;
        [FieldOffset(12)] public uint DataTransferLength;
        [FieldOffset(16)] public uint TimeOutValue;
        [FieldOffset(24)] public ulong DataBufferOffset; // ULONG_PTR
        [FieldOffset(32)] public uint SenseInfoOffset;
        [FieldOffset(36)] public fixed byte Cdb[16];
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfStorageProtocolSpecificData)]
    internal struct STORAGE_PROTOCOL_SPECIFIC_DATA
    {
        [FieldOffset(0)] public uint ProtocolType;
        [FieldOffset(4)] public uint DataType;
        [FieldOffset(8)] public uint ProtocolDataRequestValue;
        [FieldOffset(12)] public uint ProtocolDataRequestSubValue;
        [FieldOffset(16)] public uint ProtocolDataOffset;
        [FieldOffset(20)] public uint ProtocolDataLength;
        [FieldOffset(24)] public uint FixedProtocolReturnData;
        [FieldOffset(28)] public uint ProtocolDataRequestSubValue2;
        [FieldOffset(32)] public uint ProtocolDataRequestSubValue3;
        [FieldOffset(36)] public uint ProtocolDataRequestSubValue4;
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfStorageProtocolDataDescriptor)]
    internal struct STORAGE_PROTOCOL_DATA_DESCRIPTOR
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public uint Size;
        [FieldOffset(8)] public STORAGE_PROTOCOL_SPECIFIC_DATA ProtocolSpecificData;
    }

    /// <summary>STORAGE_PROTOCOL_COMMAND; sizeof is 84, the variable Command array starts at offset 80.</summary>
    [StructLayout(LayoutKind.Explicit, Size = SizeOfStorageProtocolCommand)]
    internal struct STORAGE_PROTOCOL_COMMAND
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public uint Length;
        [FieldOffset(8)] public uint ProtocolType;
        [FieldOffset(12)] public uint Flags;
        [FieldOffset(16)] public uint ReturnStatus;
        [FieldOffset(20)] public uint ErrorCode;
        [FieldOffset(24)] public uint CommandLength;
        [FieldOffset(28)] public uint ErrorInfoLength;
        [FieldOffset(32)] public uint DataToDeviceTransferLength;
        [FieldOffset(36)] public uint DataFromDeviceTransferLength;
        [FieldOffset(40)] public uint TimeOutValue;
        [FieldOffset(44)] public uint ErrorInfoOffset;
        [FieldOffset(48)] public uint DataToDeviceBufferOffset;
        [FieldOffset(52)] public uint DataFromDeviceBufferOffset;
        [FieldOffset(56)] public uint CommandSpecific;
        [FieldOffset(60)] public uint Reserved0;
        [FieldOffset(64)] public uint FixedProtocolReturnData;
        [FieldOffset(68)] public fixed uint Reserved1[3];
        [FieldOffset(OffsetOfStorageProtocolCommandCommand)] public byte Command; // [ANYSIZE_ARRAY]
    }

    /// <summary>NVME_COMMAND (64 bytes, little-endian).</summary>
    [StructLayout(LayoutKind.Explicit, Size = SizeOfNvmeCommand)]
    internal struct NVME_COMMAND
    {
        [FieldOffset(0)] public uint CDW0; // bits 0-7 OPC
        [FieldOffset(4)] public uint NSID;
        [FieldOffset(16)] public ulong MPTR;
        [FieldOffset(24)] public ulong PRP1;
        [FieldOffset(32)] public ulong PRP2;
        [FieldOffset(40)] public uint CDW10;
        [FieldOffset(44)] public uint CDW11;
        [FieldOffset(48)] public uint CDW12;
        [FieldOffset(52)] public uint CDW13;
        [FieldOffset(56)] public uint CDW14;
        [FieldOffset(60)] public uint CDW15;
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfStorageReinitializeMedia)]
    internal struct STORAGE_REINITIALIZE_MEDIA
    {
        [FieldOffset(0)] public uint Version;
        [FieldOffset(4)] public uint Size;
        [FieldOffset(8)] public uint TimeoutInSeconds;
        [FieldOffset(12)] public uint SanitizeOption; // bits 0-3 SanitizeMethod, bit 4 DisallowUnrestrictedSanitizeExit
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfDeviceManageDataSetAttributes)]
    internal struct DEVICE_MANAGE_DATA_SET_ATTRIBUTES
    {
        [FieldOffset(0)] public uint Size;
        [FieldOffset(4)] public uint Action;
        [FieldOffset(8)] public uint Flags;
        [FieldOffset(12)] public uint ParameterBlockOffset;
        [FieldOffset(16)] public uint ParameterBlockLength;
        [FieldOffset(20)] public uint DataSetRangesOffset;
        [FieldOffset(24)] public uint DataSetRangesLength;
    }

    [StructLayout(LayoutKind.Explicit, Size = SizeOfDeviceDataSetRange)]
    internal struct DEVICE_DATA_SET_RANGE
    {
        [FieldOffset(0)] public long StartingOffset;
        [FieldOffset(8)] public ulong LengthInBytes;
    }

    // ---- kernel32 ---------------------------------------------------------------------------------------------------

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial SafeFileHandle CreateFile(string fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DeviceIoControl(SafeFileHandle device, uint ioControlCode, void* inBuffer, uint inBufferSize,
        void* outBuffer, uint outBufferSize, out uint bytesReturned, IntPtr overlapped);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ReadFile(SafeFileHandle file, void* buffer, uint bytesToRead, out uint bytesRead, NativeOverlapped* overlapped);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool WriteFile(SafeFileHandle file, void* buffer, uint bytesToWrite, out uint bytesWritten, NativeOverlapped* overlapped);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool FlushFileBuffers(SafeFileHandle file);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    internal static partial IntPtr FindFirstVolumeW(char* volumeName, uint bufferLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool FindNextVolumeW(IntPtr findVolume, char* volumeName, uint bufferLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool FindVolumeClose(IntPtr findVolume);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumePathNamesForVolumeNameW(string volumeName, char* volumePathNames, uint bufferLength, out uint returnLength);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumeInformationW(string rootPathName, char* volumeNameBuffer, uint volumeNameSize,
        out uint volumeSerialNumber, out uint maximumComponentLength, out uint fileSystemFlags, char* fileSystemNameBuffer, uint fileSystemNameSize);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumePathNameW(string fileName, char* volumePathName, uint bufferLength);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetVolumeNameForVolumeMountPointW(string volumeMountPoint, char* volumeName, uint bufferLength);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint QueryDosDeviceW(string deviceName, char* targetPath, uint max);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint GetDriveTypeW(string rootPathName);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetThreadErrorMode(uint newMode, out uint oldMode);

    // ---- helpers ----------------------------------------------------------------------------------------------------

    /// <summary>DeviceIoControl wrapper returning the Win32 error (0 when the call returned TRUE).</summary>
    internal static int Ioctl(SafeFileHandle device, uint code, void* inBuffer, int inSize, void* outBuffer, int outSize, out uint returned)
    {
        if (DeviceIoControl(device, code, inBuffer, (uint)inSize, outBuffer, (uint)outSize, out returned, IntPtr.Zero))
            return 0;
        int error = Marshal.GetLastPInvokeError();
        // A FALSE return with last error 0 must never be mistaken for success.
        return error != 0 ? error : Win32IoException.ErrorGenFailure;
    }

    /// <summary>DeviceIoControl without any buffer.</summary>
    internal static int Ioctl(SafeFileHandle device, uint code) => Ioctl(device, code, null, 0, null, 0, out _);

    /// <summary>Opens a device path; returns the handle (possibly invalid) and the Win32 error (0 on success).</summary>
    internal static SafeFileHandle Open(string path, uint access, uint flags, out int win32Error)
    {
        SafeFileHandle handle = CreateFile(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, flags, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            win32Error = error != 0 ? error : Win32IoException.ErrorGenFailure;
        }
        else
        {
            win32Error = 0;
        }
        return handle;
    }

    internal static int SizeOf<T>() where T : unmanaged => Unsafe.SizeOf<T>();
}

/// <summary>One self-check of the native layer's compile-time layout assumptions.</summary>
/// <param name="Name">Structure or IOCTL name.</param>
/// <param name="Expected">Value documented in the Windows SDK headers (x64).</param>
/// <param name="Actual">Value computed from the C# declarations.</param>
public sealed record NativeLayoutCheck(string Name, long Expected, long Actual)
{
    public bool IsValid => Expected == Actual;
}

/// <summary>
/// Exposes the native structure sizes and IOCTL codes used by the Windows layer so they can be asserted by unit tests on
/// any OS (no P/Invoke is executed).
/// </summary>
public static class WindowsNativeLayout
{
    /// <summary>Every structure size and IOCTL code with its expected value.</summary>
    public static IReadOnlyList<NativeLayoutCheck> GetChecks() =>
    [
        new("STORAGE_PROPERTY_QUERY", 12, NativeMethods.SizeOf<NativeMethods.STORAGE_PROPERTY_QUERY>()),
        new("STORAGE_DESCRIPTOR_HEADER", 8, NativeMethods.SizeOf<NativeMethods.STORAGE_DESCRIPTOR_HEADER>()),
        new("STORAGE_DEVICE_DESCRIPTOR", 40, NativeMethods.SizeOf<NativeMethods.STORAGE_DEVICE_DESCRIPTOR>()),
        new("STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR", 28, NativeMethods.SizeOf<NativeMethods.STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>()),
        new("DEVICE_SEEK_PENALTY_DESCRIPTOR", 12, NativeMethods.SizeOf<NativeMethods.DEVICE_SEEK_PENALTY_DESCRIPTOR>()),
        new("DEVICE_TRIM_DESCRIPTOR", 12, NativeMethods.SizeOf<NativeMethods.DEVICE_TRIM_DESCRIPTOR>()),
        new("STORAGE_HOTPLUG_INFO", 8, NativeMethods.SizeOf<NativeMethods.STORAGE_HOTPLUG_INFO>()),
        new("STORAGE_DEVICE_NUMBER", 12, NativeMethods.SizeOf<NativeMethods.STORAGE_DEVICE_NUMBER>()),
        new("GET_LENGTH_INFORMATION", 8, NativeMethods.SizeOf<NativeMethods.GET_LENGTH_INFORMATION>()),
        new("DISK_GEOMETRY_EX", 40, NativeMethods.SizeOf<NativeMethods.DISK_GEOMETRY_EX>()),
        new("GET_DISK_ATTRIBUTES", 16, NativeMethods.SizeOf<NativeMethods.GET_DISK_ATTRIBUTES>()),
        new("DRIVE_LAYOUT_INFORMATION_EX (header)", 48, NativeMethods.SizeOf<NativeMethods.DRIVE_LAYOUT_INFORMATION_EX_HEADER>()),
        new("PARTITION_INFORMATION_EX", 144, NativeMethods.SizeOf<NativeMethods.PARTITION_INFORMATION_EX>()),
        new("DISK_EXTENT", 24, NativeMethods.SizeOf<NativeMethods.DISK_EXTENT>()),
        new("ATA_PASS_THROUGH_EX", 48, NativeMethods.SizeOf<NativeMethods.ATA_PASS_THROUGH_EX>()),
        new("SCSI_PASS_THROUGH", 56, NativeMethods.SizeOf<NativeMethods.SCSI_PASS_THROUGH>()),
        new("STORAGE_PROTOCOL_SPECIFIC_DATA", 40, NativeMethods.SizeOf<NativeMethods.STORAGE_PROTOCOL_SPECIFIC_DATA>()),
        new("STORAGE_PROTOCOL_DATA_DESCRIPTOR", 48, NativeMethods.SizeOf<NativeMethods.STORAGE_PROTOCOL_DATA_DESCRIPTOR>()),
        new("STORAGE_PROTOCOL_COMMAND", 84, NativeMethods.SizeOf<NativeMethods.STORAGE_PROTOCOL_COMMAND>()),
        new("NVME_COMMAND", 64, NativeMethods.SizeOf<NativeMethods.NVME_COMMAND>()),
        new("STORAGE_REINITIALIZE_MEDIA", 16, NativeMethods.SizeOf<NativeMethods.STORAGE_REINITIALIZE_MEDIA>()),
        new("DEVICE_MANAGE_DATA_SET_ATTRIBUTES", 28, NativeMethods.SizeOf<NativeMethods.DEVICE_MANAGE_DATA_SET_ATTRIBUTES>()),
        new("DEVICE_DATA_SET_RANGE", 16, NativeMethods.SizeOf<NativeMethods.DEVICE_DATA_SET_RANGE>()),

        new("IOCTL_STORAGE_GET_HOTPLUG_INFO", 0x002D0C14, NativeMethods.IOCTL_STORAGE_GET_HOTPLUG_INFO),
        new("IOCTL_STORAGE_GET_DEVICE_NUMBER", 0x002D1080, NativeMethods.IOCTL_STORAGE_GET_DEVICE_NUMBER),
        new("IOCTL_STORAGE_PROTOCOL_COMMAND", 0x002DD3C0, NativeMethods.IOCTL_STORAGE_PROTOCOL_COMMAND),
        new("IOCTL_STORAGE_QUERY_PROPERTY", 0x002D1400, NativeMethods.IOCTL_STORAGE_QUERY_PROPERTY),
        new("IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES", 0x002D9404, NativeMethods.IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES),
        new("IOCTL_STORAGE_REINITIALIZE_MEDIA", 0x002D9640, NativeMethods.IOCTL_STORAGE_REINITIALIZE_MEDIA),
        new("IOCTL_DISK_IS_WRITABLE", 0x00070024, NativeMethods.IOCTL_DISK_IS_WRITABLE),
        new("IOCTL_DISK_GET_DRIVE_LAYOUT_EX", 0x00070050, NativeMethods.IOCTL_DISK_GET_DRIVE_LAYOUT_EX),
        new("IOCTL_DISK_GET_LENGTH_INFO", 0x0007405C, NativeMethods.IOCTL_DISK_GET_LENGTH_INFO),
        new("IOCTL_DISK_GET_DRIVE_GEOMETRY_EX", 0x000700A0, NativeMethods.IOCTL_DISK_GET_DRIVE_GEOMETRY_EX),
        new("IOCTL_DISK_GET_DISK_ATTRIBUTES", 0x000700F0, NativeMethods.IOCTL_DISK_GET_DISK_ATTRIBUTES),
        new("IOCTL_DISK_IS_CLUSTERED", 0x000700F8, NativeMethods.IOCTL_DISK_IS_CLUSTERED),
        new("IOCTL_DISK_DELETE_DRIVE_LAYOUT", 0x0007C100, NativeMethods.IOCTL_DISK_DELETE_DRIVE_LAYOUT),
        new("IOCTL_DISK_UPDATE_PROPERTIES", 0x00070140, NativeMethods.IOCTL_DISK_UPDATE_PROPERTIES),
        new("FSCTL_LOCK_VOLUME", 0x00090018, NativeMethods.FSCTL_LOCK_VOLUME),
        new("FSCTL_UNLOCK_VOLUME", 0x0009001C, NativeMethods.FSCTL_UNLOCK_VOLUME),
        new("FSCTL_DISMOUNT_VOLUME", 0x00090020, NativeMethods.FSCTL_DISMOUNT_VOLUME),
        new("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS", 0x00560000, NativeMethods.IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS),
        new("IOCTL_SCSI_PASS_THROUGH", 0x0004D004, NativeMethods.IOCTL_SCSI_PASS_THROUGH),
        new("IOCTL_ATA_PASS_THROUGH", 0x0004D02C, NativeMethods.IOCTL_ATA_PASS_THROUGH),
    ];
}
