using System.Runtime.CompilerServices;
using SecureErase.Core;
using static SecureErase.Core.NativeMethods;

namespace SecureErase.Tests.Windows;

/// <summary>
/// Pins the native structure layouts (Windows 10/11 x64) and IOCTL codes of the Windows layer to the values documented
/// in the Windows SDK headers (winioctl.h, ntddscsi.h, ntddstor.h, nvme.h). Every expected number below is a literal
/// taken from the headers, never derived from the constants under test. The tests only measure layout, so they run on
/// any OS; no P/Invoke is executed.
/// </summary>
// The pass-through transports are [SupportedOSPlatform("windows")]; only their compile-time layout constants are read here.
#pragma warning disable CA1416
public unsafe class StructLayoutTests
{
    private static int Size<T>() where T : unmanaged => sizeof(T);

    /// <summary>Byte offset of <paramref name="field"/> inside <paramref name="owner"/>.</summary>
    private static int Off<T, TField>(ref T owner, ref TField field) where T : unmanaged =>
        (int)Unsafe.ByteOffset(ref Unsafe.As<T, byte>(ref owner), ref Unsafe.As<TField, byte>(ref field));

    // ---- IOCTL / FSCTL codes ------------------------------------------------------------------------------------

    [Fact]
    public void CtlCode_MatchesTheWinioctlMacro()
    {
        // CTL_CODE(t, f, m, a) = (t << 16) | (a << 14) | (f << 2) | m
        Assert.Equal(0x002DD3C0u, CtlCode(0x2D, 0x04F0, 0, 3));
        Assert.Equal(0x00090018u, CtlCode(0x09, 6, 0, 0));
    }

    [Fact]
    public void StorageIoctls_HaveDocumentedValues()
    {
        Assert.Equal(0x002D0C14u, IOCTL_STORAGE_GET_HOTPLUG_INFO);
        Assert.Equal(0x002D1080u, IOCTL_STORAGE_GET_DEVICE_NUMBER);
        Assert.Equal(0x002DD3C0u, IOCTL_STORAGE_PROTOCOL_COMMAND);
        Assert.Equal(0x002D1400u, IOCTL_STORAGE_QUERY_PROPERTY);
        Assert.Equal(0x002D9404u, IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES);
        Assert.Equal(0x002D9640u, IOCTL_STORAGE_REINITIALIZE_MEDIA);
    }

    [Fact]
    public void DiskIoctls_HaveDocumentedValues()
    {
        Assert.Equal(0x00070024u, IOCTL_DISK_IS_WRITABLE);
        Assert.Equal(0x00070050u, IOCTL_DISK_GET_DRIVE_LAYOUT_EX);
        Assert.Equal(0x0007405Cu, IOCTL_DISK_GET_LENGTH_INFO);
        Assert.Equal(0x000700A0u, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX);
        Assert.Equal(0x000700F0u, IOCTL_DISK_GET_DISK_ATTRIBUTES);
        Assert.Equal(0x000700F8u, IOCTL_DISK_IS_CLUSTERED);
        Assert.Equal(0x0007C100u, IOCTL_DISK_DELETE_DRIVE_LAYOUT);
        Assert.Equal(0x00070140u, IOCTL_DISK_UPDATE_PROPERTIES);
    }

    [Fact]
    public void VolumeAndPassThroughIoctls_HaveDocumentedValues()
    {
        Assert.Equal(0x00090018u, FSCTL_LOCK_VOLUME);
        Assert.Equal(0x0009001Cu, FSCTL_UNLOCK_VOLUME);
        Assert.Equal(0x00090020u, FSCTL_DISMOUNT_VOLUME);
        Assert.Equal(0x00560000u, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS);
        Assert.Equal(0x0004D004u, IOCTL_SCSI_PASS_THROUGH);
        Assert.Equal(0x0004D02Cu, IOCTL_ATA_PASS_THROUGH);
    }

    [Fact]
    public void LayoutSelfCheck_ListsNoMismatch()
    {
        var checks = WindowsNativeLayout.GetChecks();
        Assert.NotEmpty(checks);
        Assert.All(checks, c => Assert.True(c.IsValid, $"{c.Name}: expected {c.Expected}, actual {c.Actual}"));
    }

    // ---- flag / enum constants -----------------------------------------------------------------------------------

    [Fact]
    public void CreateFileAndPropertyConstants_HaveDocumentedValues()
    {
        Assert.Equal(0x80000000u, GENERIC_READ);
        Assert.Equal(0x40000000u, GENERIC_WRITE);
        Assert.Equal(1u, FILE_SHARE_READ);
        Assert.Equal(2u, FILE_SHARE_WRITE);
        Assert.Equal(3u, OPEN_EXISTING);
        Assert.Equal(0x20000000u, FILE_FLAG_NO_BUFFERING);
        Assert.Equal(0x80000000u, FILE_FLAG_WRITE_THROUGH);

        Assert.Equal(0u, StorageDeviceProperty);
        Assert.Equal(6u, StorageAccessAlignmentProperty);
        Assert.Equal(7u, StorageDeviceSeekPenaltyProperty);
        Assert.Equal(8u, StorageDeviceTrimProperty);
        Assert.Equal(49u, StorageAdapterProtocolSpecificProperty);
        Assert.Equal(50u, StorageDeviceProtocolSpecificProperty);
        Assert.Equal(0u, PropertyStandardQuery);

        Assert.Equal(3u, ProtocolTypeNvme);
        Assert.Equal(1u, NVMeDataTypeIdentify);
        Assert.Equal(2u, NVMeDataTypeLogPage);
        Assert.Equal(0u, NVME_IDENTIFY_CNS_SPECIFIC_NAMESPACE);
        Assert.Equal(1u, NVME_IDENTIFY_CNS_CONTROLLER);

        Assert.Equal(1u, STORAGE_PROTOCOL_STRUCTURE_VERSION);
        Assert.Equal(0x80000000u, STORAGE_PROTOCOL_COMMAND_FLAG_ADAPTER_REQUEST);
        Assert.Equal(0x40u, STORAGE_PROTOCOL_COMMAND_LENGTH_NVME);
        Assert.Equal(1u, STORAGE_PROTOCOL_SPECIFIC_NVME_ADMIN_COMMAND);
        Assert.Equal(64, NvmeErrorInfoLength);

        Assert.Equal(1u, DeviceDsmAction_Trim);
        Assert.Equal(0x80000000u, DEVICE_DSM_FLAG_TRIM_NOT_FS_ALLOCATED);
        Assert.Equal(1ul, DISK_ATTRIBUTE_OFFLINE);
        Assert.Equal(2ul, DISK_ATTRIBUTE_READ_ONLY);

        Assert.Equal((ushort)0x01, ATA_FLAGS_DRDY_REQUIRED);
        Assert.Equal((ushort)0x02, ATA_FLAGS_DATA_IN);
        Assert.Equal((ushort)0x04, ATA_FLAGS_DATA_OUT);
        Assert.Equal((ushort)0x08, ATA_FLAGS_48BIT_COMMAND);
        Assert.Equal((byte)0, SCSI_IOCTL_DATA_OUT);
        Assert.Equal((byte)1, SCSI_IOCTL_DATA_IN);
        Assert.Equal((byte)2, SCSI_IOCTL_DATA_UNSPECIFIED);
    }

    [Fact]
    public void BusTypeAndPartitionStyle_MatchWindowsEnumerations()
    {
        // STORAGE_BUS_TYPE (the enumerator casts the native value directly).
        Assert.Equal(1, (int)BusType.Scsi);
        Assert.Equal(3, (int)BusType.Ata);
        Assert.Equal(7, (int)BusType.Usb);
        Assert.Equal(8, (int)BusType.Raid);
        Assert.Equal(10, (int)BusType.Sas);
        Assert.Equal(11, (int)BusType.Sata);
        Assert.Equal(12, (int)BusType.Sd);
        Assert.Equal(13, (int)BusType.Mmc);
        Assert.Equal(14, (int)BusType.Virtual);
        Assert.Equal(15, (int)BusType.FileBackedVirtual);
        Assert.Equal(16, (int)BusType.StorageSpaces);
        Assert.Equal(17, (int)BusType.Nvme);
        Assert.Equal(18, (int)BusType.Scm);
        Assert.Equal(19, (int)BusType.Ufs);

        Assert.Equal(0u, PARTITION_STYLE_MBR);
        Assert.Equal(1u, PARTITION_STYLE_GPT);
        Assert.Equal(2u, PARTITION_STYLE_RAW);
        Assert.Equal(0, (int)PartitionStyle.Mbr);
        Assert.Equal(1, (int)PartitionStyle.Gpt);
        Assert.Equal(2, (int)PartitionStyle.Raw);

        // STORAGE_SANITIZE_METHOD
        Assert.Equal(0, (int)ReinitializeSanitizeMethod.Default);
        Assert.Equal(1, (int)ReinitializeSanitizeMethod.BlockErase);
        Assert.Equal(2, (int)ReinitializeSanitizeMethod.CryptoErase);
    }

    // ---- storage property structures -----------------------------------------------------------------------------

    [Fact]
    public void StoragePropertyQuery_Layout()
    {
        Assert.Equal(12, Size<STORAGE_PROPERTY_QUERY>());
        STORAGE_PROPERTY_QUERY s = default;
        Assert.Equal(0, Off(ref s, ref s.PropertyId));
        Assert.Equal(4, Off(ref s, ref s.QueryType));
        Assert.Equal(8, Off(ref s, ref s.AdditionalParameters));

        Assert.Equal(8, Size<STORAGE_DESCRIPTOR_HEADER>());
        STORAGE_DESCRIPTOR_HEADER h = default;
        Assert.Equal(0, Off(ref h, ref h.Version));
        Assert.Equal(4, Off(ref h, ref h.Size));
    }

    [Fact]
    public void StorageDeviceDescriptor_Layout()
    {
        Assert.Equal(40, Size<STORAGE_DEVICE_DESCRIPTOR>());
        STORAGE_DEVICE_DESCRIPTOR s = default;
        Assert.Equal(0, Off(ref s, ref s.Version));
        Assert.Equal(4, Off(ref s, ref s.Size));
        Assert.Equal(8, Off(ref s, ref s.DeviceType));
        Assert.Equal(9, Off(ref s, ref s.DeviceTypeModifier));
        Assert.Equal(10, Off(ref s, ref s.RemovableMedia));
        Assert.Equal(11, Off(ref s, ref s.CommandQueueing));
        Assert.Equal(12, Off(ref s, ref s.VendorIdOffset));
        Assert.Equal(16, Off(ref s, ref s.ProductIdOffset));
        Assert.Equal(20, Off(ref s, ref s.ProductRevisionOffset));
        Assert.Equal(24, Off(ref s, ref s.SerialNumberOffset));
        Assert.Equal(28, Off(ref s, ref s.BusType));
        Assert.Equal(32, Off(ref s, ref s.RawPropertiesLength));
        Assert.Equal(36, Off(ref s, ref s.RawDeviceProperties));
    }

    [Fact]
    public void AlignmentSeekPenaltyTrimHotplug_Layout()
    {
        Assert.Equal(28, Size<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>());
        STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR a = default;
        Assert.Equal(8, Off(ref a, ref a.BytesPerCacheLine));
        Assert.Equal(12, Off(ref a, ref a.BytesOffsetForCacheAlignment));
        Assert.Equal(16, Off(ref a, ref a.BytesPerLogicalSector));
        Assert.Equal(20, Off(ref a, ref a.BytesPerPhysicalSector));
        Assert.Equal(24, Off(ref a, ref a.BytesOffsetForSectorAlignment));

        Assert.Equal(12, Size<DEVICE_SEEK_PENALTY_DESCRIPTOR>());
        DEVICE_SEEK_PENALTY_DESCRIPTOR p = default;
        Assert.Equal(8, Off(ref p, ref p.IncursSeekPenalty));

        Assert.Equal(12, Size<DEVICE_TRIM_DESCRIPTOR>());
        DEVICE_TRIM_DESCRIPTOR t = default;
        Assert.Equal(8, Off(ref t, ref t.TrimEnabled));

        Assert.Equal(8, Size<STORAGE_HOTPLUG_INFO>());
        STORAGE_HOTPLUG_INFO h = default;
        Assert.Equal(0, Off(ref h, ref h.Size));
        Assert.Equal(4, Off(ref h, ref h.MediaRemovable));
        Assert.Equal(5, Off(ref h, ref h.MediaHotplug));
        Assert.Equal(6, Off(ref h, ref h.DeviceHotplug));
        Assert.Equal(7, Off(ref h, ref h.WriteCacheEnableOverride));
    }

    // ---- disk / volume structures --------------------------------------------------------------------------------

    [Fact]
    public void DeviceNumberLengthGeometryAttributes_Layout()
    {
        Assert.Equal(12, Size<STORAGE_DEVICE_NUMBER>());
        STORAGE_DEVICE_NUMBER n = default;
        Assert.Equal(0, Off(ref n, ref n.DeviceType));
        Assert.Equal(4, Off(ref n, ref n.DeviceNumber));
        Assert.Equal(8, Off(ref n, ref n.PartitionNumber));

        Assert.Equal(8, Size<GET_LENGTH_INFORMATION>());
        GET_LENGTH_INFORMATION l = default;
        Assert.Equal(0, Off(ref l, ref l.Length));

        Assert.Equal(40, Size<DISK_GEOMETRY_EX>());
        DISK_GEOMETRY_EX g = default;
        Assert.Equal(0, Off(ref g, ref g.Cylinders));
        Assert.Equal(8, Off(ref g, ref g.MediaType));
        Assert.Equal(12, Off(ref g, ref g.TracksPerCylinder));
        Assert.Equal(16, Off(ref g, ref g.SectorsPerTrack));
        Assert.Equal(20, Off(ref g, ref g.BytesPerSector));
        Assert.Equal(24, Off(ref g, ref g.DiskSize));
        Assert.Equal(32, Off(ref g, ref g.Data));

        Assert.Equal(16, Size<GET_DISK_ATTRIBUTES>());
        GET_DISK_ATTRIBUTES a = default;
        Assert.Equal(0, Off(ref a, ref a.Version));
        Assert.Equal(8, Off(ref a, ref a.Attributes));
    }

    [Fact]
    public void LayoutId_And_ClusterQueryClassification()
    {
        var guid = new Guid("0a1b2c3d-1111-2222-3333-444455556666");
        Assert.Equal("MBR:0000BEEF", WindowsDiskEnumerator.FormatLayoutId(0, 0xBEEF, guid));
        Assert.Equal("GPT:0A1B2C3D-1111-2222-3333-444455556666", WindowsDiskEnumerator.FormatLayoutId(1, 0xBEEF, guid));
        Assert.Equal("RAW", WindowsDiskEnumerator.FormatLayoutId(2, 0, Guid.Empty));
        Assert.Equal("", WindowsDiskEnumerator.FormatLayoutId(7, 0, Guid.Empty));

        // Only "this stack does not implement the query" means "not a cluster disk"; any other failure is unknown,
        // and unknown is protected.
        foreach (int notImplemented in new[] { 1, 50, 87 }) Assert.True(WindowsDiskEnumerator.IsClusterQueryUnsupported(notImplemented));
        foreach (int other in new[] { 0, 5, 21, 31, 121, 170, 1117 }) Assert.False(WindowsDiskEnumerator.IsClusterQueryUnsupported(other));
    }

    [Fact]
    public void DriveLayoutInformationEx_Layout()
    {
        // FIELD_OFFSET(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry) == 48
        Assert.Equal(48, Size<DRIVE_LAYOUT_INFORMATION_EX_HEADER>());
        Assert.Equal(48, SizeOfDriveLayoutInformationExHeader);
        DRIVE_LAYOUT_INFORMATION_EX_HEADER s = default;
        Assert.Equal(0, Off(ref s, ref s.PartitionStyle));
        Assert.Equal(4, Off(ref s, ref s.PartitionCount));
        Assert.Equal(8, Off(ref s, ref s.MbrSignature));
        Assert.Equal(12, Off(ref s, ref s.MbrCheckSum));
        Assert.Equal(8, Off(ref s, ref s.GptDiskId));
        Assert.Equal(24, Off(ref s, ref s.GptStartingUsableOffset));
        Assert.Equal(32, Off(ref s, ref s.GptUsableLength));
        Assert.Equal(40, Off(ref s, ref s.GptMaxPartitionCount));
    }

    [Fact]
    public void PartitionInformationEx_Layout()
    {
        Assert.Equal(144, Size<PARTITION_INFORMATION_EX>());
        PARTITION_INFORMATION_EX s = default;
        Assert.Equal(0, Off(ref s, ref s.PartitionStyle));
        Assert.Equal(8, Off(ref s, ref s.StartingOffset));
        Assert.Equal(16, Off(ref s, ref s.PartitionLength));
        Assert.Equal(24, Off(ref s, ref s.PartitionNumber));
        Assert.Equal(28, Off(ref s, ref s.RewritePartition));
        Assert.Equal(29, Off(ref s, ref s.IsServicePartition));
        Assert.Equal(32, Off(ref s, ref s.MbrPartitionType));
        Assert.Equal(33, Off(ref s, ref s.MbrBootIndicator));
        Assert.Equal(34, Off(ref s, ref s.MbrRecognizedPartition));
        Assert.Equal(36, Off(ref s, ref s.MbrHiddenSectors));
        Assert.Equal(40, Off(ref s, ref s.MbrPartitionId));
        Assert.Equal(32, Off(ref s, ref s.GptPartitionType));
        Assert.Equal(48, Off(ref s, ref s.GptPartitionId));
        Assert.Equal(64, Off(ref s, ref s.GptAttributes));
        Assert.Equal(72, Off(ref s, ref s.GptName[0]));
        Assert.Equal(16, Size<Guid>());
    }

    [Fact]
    public void VolumeDiskExtents_Layout()
    {
        // FIELD_OFFSET(VOLUME_DISK_EXTENTS, Extents) == 8 on x64
        Assert.Equal(8, SizeOfVolumeDiskExtentsHeader);
        Assert.Equal(24, Size<DISK_EXTENT>());
        DISK_EXTENT e = default;
        Assert.Equal(0, Off(ref e, ref e.DiskNumber));
        Assert.Equal(8, Off(ref e, ref e.StartingOffset));
        Assert.Equal(16, Off(ref e, ref e.ExtentLength));
    }

    // ---- pass-through structures ---------------------------------------------------------------------------------

    [Fact]
    public void AtaPassThroughEx_Layout()
    {
        Assert.Equal(48, Size<ATA_PASS_THROUGH_EX>());
        ATA_PASS_THROUGH_EX s = default;
        Assert.Equal(0, Off(ref s, ref s.Length));
        Assert.Equal(2, Off(ref s, ref s.AtaFlags));
        Assert.Equal(4, Off(ref s, ref s.PathId));
        Assert.Equal(5, Off(ref s, ref s.TargetId));
        Assert.Equal(6, Off(ref s, ref s.Lun));
        Assert.Equal(7, Off(ref s, ref s.ReservedAsUchar));
        Assert.Equal(8, Off(ref s, ref s.DataTransferLength));
        Assert.Equal(12, Off(ref s, ref s.TimeOutValue));
        Assert.Equal(16, Off(ref s, ref s.ReservedAsUlong));
        Assert.Equal(24, Off(ref s, ref s.DataBufferOffset)); // ULONG_PTR, 8-aligned on x64
        Assert.Equal(32, Off(ref s, ref s.PreviousTaskFile[0]));
        Assert.Equal(40, Off(ref s, ref s.CurrentTaskFile[0]));

        // The data area must start at or after the header and be 8-byte aligned.
        Assert.True(WindowsAtaPassThrough.DataOffset >= 48);
        Assert.Equal(0, WindowsAtaPassThrough.DataOffset % 8);
    }

    [Fact]
    public void ScsiPassThrough_Layout()
    {
        Assert.Equal(56, Size<SCSI_PASS_THROUGH>());
        SCSI_PASS_THROUGH s = default;
        Assert.Equal(0, Off(ref s, ref s.Length));
        Assert.Equal(2, Off(ref s, ref s.ScsiStatus));
        Assert.Equal(3, Off(ref s, ref s.PathId));
        Assert.Equal(4, Off(ref s, ref s.TargetId));
        Assert.Equal(5, Off(ref s, ref s.Lun));
        Assert.Equal(6, Off(ref s, ref s.CdbLength));
        Assert.Equal(7, Off(ref s, ref s.SenseInfoLength));
        Assert.Equal(8, Off(ref s, ref s.DataIn));
        Assert.Equal(12, Off(ref s, ref s.DataTransferLength));
        Assert.Equal(16, Off(ref s, ref s.TimeOutValue));
        Assert.Equal(24, Off(ref s, ref s.DataBufferOffset)); // ULONG_PTR, 8-aligned on x64
        Assert.Equal(32, Off(ref s, ref s.SenseInfoOffset));
        Assert.Equal(36, Off(ref s, ref s.Cdb[0]));

        Assert.Equal(56, WindowsScsiPassThrough.SenseOffset);
        Assert.Equal(32, WindowsScsiPassThrough.SenseLength);
        Assert.Equal(88, WindowsScsiPassThrough.DataOffset);
    }

    // ---- NVMe structures -----------------------------------------------------------------------------------------

    [Fact]
    public void StorageProtocolSpecificData_Layout()
    {
        Assert.Equal(40, Size<STORAGE_PROTOCOL_SPECIFIC_DATA>());
        STORAGE_PROTOCOL_SPECIFIC_DATA s = default;
        Assert.Equal(0, Off(ref s, ref s.ProtocolType));
        Assert.Equal(4, Off(ref s, ref s.DataType));
        Assert.Equal(8, Off(ref s, ref s.ProtocolDataRequestValue));
        Assert.Equal(12, Off(ref s, ref s.ProtocolDataRequestSubValue));
        Assert.Equal(16, Off(ref s, ref s.ProtocolDataOffset));
        Assert.Equal(20, Off(ref s, ref s.ProtocolDataLength));
        Assert.Equal(24, Off(ref s, ref s.FixedProtocolReturnData));
        Assert.Equal(28, Off(ref s, ref s.ProtocolDataRequestSubValue2));
        Assert.Equal(32, Off(ref s, ref s.ProtocolDataRequestSubValue3));
        Assert.Equal(36, Off(ref s, ref s.ProtocolDataRequestSubValue4));

        Assert.Equal(48, Size<STORAGE_PROTOCOL_DATA_DESCRIPTOR>());
        STORAGE_PROTOCOL_DATA_DESCRIPTOR d = default;
        Assert.Equal(0, Off(ref d, ref d.Version));
        Assert.Equal(4, Off(ref d, ref d.Size));
        Assert.Equal(8, Off(ref d, ref d.ProtocolSpecificData));
    }

    [Fact]
    public void StorageProtocolCommand_Layout()
    {
        Assert.Equal(84, Size<STORAGE_PROTOCOL_COMMAND>());
        Assert.Equal(80, OffsetOfStorageProtocolCommandCommand);
        STORAGE_PROTOCOL_COMMAND s = default;
        Assert.Equal(0, Off(ref s, ref s.Version));
        Assert.Equal(4, Off(ref s, ref s.Length));
        Assert.Equal(8, Off(ref s, ref s.ProtocolType));
        Assert.Equal(12, Off(ref s, ref s.Flags));
        Assert.Equal(16, Off(ref s, ref s.ReturnStatus));
        Assert.Equal(20, Off(ref s, ref s.ErrorCode));
        Assert.Equal(24, Off(ref s, ref s.CommandLength));
        Assert.Equal(28, Off(ref s, ref s.ErrorInfoLength));
        Assert.Equal(32, Off(ref s, ref s.DataToDeviceTransferLength));
        Assert.Equal(36, Off(ref s, ref s.DataFromDeviceTransferLength));
        Assert.Equal(40, Off(ref s, ref s.TimeOutValue));
        Assert.Equal(44, Off(ref s, ref s.ErrorInfoOffset));
        Assert.Equal(48, Off(ref s, ref s.DataToDeviceBufferOffset));
        Assert.Equal(52, Off(ref s, ref s.DataFromDeviceBufferOffset));
        Assert.Equal(56, Off(ref s, ref s.CommandSpecific));
        Assert.Equal(60, Off(ref s, ref s.Reserved0));
        Assert.Equal(64, Off(ref s, ref s.FixedProtocolReturnData));
        Assert.Equal(68, Off(ref s, ref s.Reserved1[0]));
        Assert.Equal(80, Off(ref s, ref s.Command));
    }

    [Fact]
    public void NvmeCommand_Layout()
    {
        Assert.Equal(64, Size<NVME_COMMAND>());
        NVME_COMMAND s = default;
        Assert.Equal(0, Off(ref s, ref s.CDW0));
        Assert.Equal(4, Off(ref s, ref s.NSID));
        Assert.Equal(16, Off(ref s, ref s.MPTR));
        Assert.Equal(24, Off(ref s, ref s.PRP1));
        Assert.Equal(32, Off(ref s, ref s.PRP2));
        Assert.Equal(40, Off(ref s, ref s.CDW10));
        Assert.Equal(44, Off(ref s, ref s.CDW11));
        Assert.Equal(48, Off(ref s, ref s.CDW12));
        Assert.Equal(52, Off(ref s, ref s.CDW13));
        Assert.Equal(56, Off(ref s, ref s.CDW14));
        Assert.Equal(60, Off(ref s, ref s.CDW15));
    }

    // ---- reinitialize media / TRIM -------------------------------------------------------------------------------

    [Fact]
    public void StorageReinitializeMedia_Layout()
    {
        Assert.Equal(16, Size<STORAGE_REINITIALIZE_MEDIA>());
        STORAGE_REINITIALIZE_MEDIA s = default;
        Assert.Equal(0, Off(ref s, ref s.Version));
        Assert.Equal(4, Off(ref s, ref s.Size));
        Assert.Equal(8, Off(ref s, ref s.TimeoutInSeconds));
        Assert.Equal(12, Off(ref s, ref s.SanitizeOption));
    }

    [Fact]
    public void ManageDataSetAttributes_Layout()
    {
        Assert.Equal(28, Size<DEVICE_MANAGE_DATA_SET_ATTRIBUTES>());
        DEVICE_MANAGE_DATA_SET_ATTRIBUTES s = default;
        Assert.Equal(0, Off(ref s, ref s.Size));
        Assert.Equal(4, Off(ref s, ref s.Action));
        Assert.Equal(8, Off(ref s, ref s.Flags));
        Assert.Equal(12, Off(ref s, ref s.ParameterBlockOffset));
        Assert.Equal(16, Off(ref s, ref s.ParameterBlockLength));
        Assert.Equal(20, Off(ref s, ref s.DataSetRangesOffset));
        Assert.Equal(24, Off(ref s, ref s.DataSetRangesLength));

        Assert.Equal(16, Size<DEVICE_DATA_SET_RANGE>());
        DEVICE_DATA_SET_RANGE r = default;
        Assert.Equal(0, Off(ref r, ref r.StartingOffset));
        Assert.Equal(8, Off(ref r, ref r.LengthInBytes));
    }

    /// <summary>The SizeOf* constants are what the native layer passes as buffer lengths; they must equal sizeof.</summary>
    [Fact]
    public void SizeConstants_EqualSizeof()
    {
        Assert.Equal(SizeOfStoragePropertyQuery, Size<STORAGE_PROPERTY_QUERY>());
        Assert.Equal(SizeOfStorageDescriptorHeader, Size<STORAGE_DESCRIPTOR_HEADER>());
        Assert.Equal(SizeOfStorageDeviceDescriptor, Size<STORAGE_DEVICE_DESCRIPTOR>());
        Assert.Equal(SizeOfStorageAccessAlignmentDescriptor, Size<STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR>());
        Assert.Equal(SizeOfDeviceSeekPenaltyDescriptor, Size<DEVICE_SEEK_PENALTY_DESCRIPTOR>());
        Assert.Equal(SizeOfDeviceTrimDescriptor, Size<DEVICE_TRIM_DESCRIPTOR>());
        Assert.Equal(SizeOfStorageHotplugInfo, Size<STORAGE_HOTPLUG_INFO>());
        Assert.Equal(SizeOfStorageDeviceNumber, Size<STORAGE_DEVICE_NUMBER>());
        Assert.Equal(SizeOfGetLengthInformation, Size<GET_LENGTH_INFORMATION>());
        Assert.Equal(SizeOfDiskGeometryEx, Size<DISK_GEOMETRY_EX>());
        Assert.Equal(SizeOfGetDiskAttributes, Size<GET_DISK_ATTRIBUTES>());
        Assert.Equal(SizeOfPartitionInformationEx, Size<PARTITION_INFORMATION_EX>());
        Assert.Equal(SizeOfDiskExtent, Size<DISK_EXTENT>());
        Assert.Equal(SizeOfAtaPassThroughEx, Size<ATA_PASS_THROUGH_EX>());
        Assert.Equal(SizeOfScsiPassThrough, Size<SCSI_PASS_THROUGH>());
        Assert.Equal(SizeOfStorageProtocolSpecificData, Size<STORAGE_PROTOCOL_SPECIFIC_DATA>());
        Assert.Equal(SizeOfStorageProtocolDataDescriptor, Size<STORAGE_PROTOCOL_DATA_DESCRIPTOR>());
        Assert.Equal(SizeOfStorageProtocolCommand, Size<STORAGE_PROTOCOL_COMMAND>());
        Assert.Equal(SizeOfNvmeCommand, Size<NVME_COMMAND>());
        Assert.Equal(SizeOfStorageReinitializeMedia, Size<STORAGE_REINITIALIZE_MEDIA>());
        Assert.Equal(SizeOfDeviceManageDataSetAttributes, Size<DEVICE_MANAGE_DATA_SET_ATTRIBUTES>());
        Assert.Equal(SizeOfDeviceDataSetRange, Size<DEVICE_DATA_SET_RANGE>());
    }
}
