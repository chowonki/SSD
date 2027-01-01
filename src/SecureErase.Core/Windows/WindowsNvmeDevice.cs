using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace SecureErase.Core;

/// <summary>
/// Literal NVMe transport: IOCTL_STORAGE_QUERY_PROPERTY protocol-specific queries (Identify, Get Log Page) and
/// IOCTL_STORAGE_PROTOCOL_COMMAND (no-data admin commands). No retries, no interpretation of device status.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class WindowsNvmeDevice : INvmeDevice
{
    /// <summary>FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters) = offset of STORAGE_PROTOCOL_SPECIFIC_DATA in
    /// the input AND of ProtocolSpecificData in the returned STORAGE_PROTOCOL_DATA_DESCRIPTOR.</summary>
    private const int ProtocolDataStructOffset = 8;

    private const int ErrorInfoOffset = NativeMethods.OffsetOfStorageProtocolCommandCommand + NativeMethods.SizeOfNvmeCommand; // 144
    private const int ProtocolCommandBufferSize = ErrorInfoOffset + NativeMethods.NvmeErrorInfoLength; // 208

    private readonly SafeFileHandle _disk;

    public WindowsNvmeDevice(SafeFileHandle disk)
    {
        ArgumentNullException.ThrowIfNull(disk);
        _disk = disk;
    }

    public NvmeDataResult IdentifyController() =>
        Query(NativeMethods.StorageAdapterProtocolSpecificProperty, NativeMethods.NVMeDataTypeIdentify,
            NativeMethods.NVME_IDENTIFY_CNS_CONTROLLER, 0, NativeMethods.NVME_IDENTIFY_SIZE);

    public NvmeDataResult IdentifyNamespace(uint namespaceId = 0) =>
        Query(NativeMethods.StorageDeviceProtocolSpecificProperty, NativeMethods.NVMeDataTypeIdentify,
            NativeMethods.NVME_IDENTIFY_CNS_SPECIFIC_NAMESPACE, namespaceId, NativeMethods.NVME_IDENTIFY_SIZE);

    public NvmeDataResult GetLogPage(byte logId, int length, NvmeQueryScope scope)
    {
        if (length < 512)
            throw new ArgumentOutOfRangeException(nameof(length), "A log page request must be at least 512 bytes.");
        if (length > 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(length), "Log page request too large.");
        uint propertyId = scope switch
        {
            NvmeQueryScope.Adapter => NativeMethods.StorageAdapterProtocolSpecificProperty,
            NvmeQueryScope.Device => NativeMethods.StorageDeviceProtocolSpecificProperty,
            _ => throw new ArgumentOutOfRangeException(nameof(scope)),
        };
        return Query(propertyId, NativeMethods.NVMeDataTypeLogPage, logId, 0, length);
    }

    private NvmeDataResult Query(uint propertyId, uint dataType, uint requestValue, uint requestSubValue, int dataLength)
    {
        ObjectDisposedException.ThrowIf(_disk.IsClosed, this);

        int total = ProtocolDataStructOffset + NativeMethods.SizeOfStorageProtocolSpecificData + dataLength;
        byte* buffer = (byte*)NativeMemory.AllocZeroed((nuint)total);
        try
        {
            var query = (NativeMethods.STORAGE_PROPERTY_QUERY*)buffer;
            query->PropertyId = propertyId;
            query->QueryType = NativeMethods.PropertyStandardQuery;

            var data = (NativeMethods.STORAGE_PROTOCOL_SPECIFIC_DATA*)(buffer + ProtocolDataStructOffset);
            data->ProtocolType = NativeMethods.ProtocolTypeNvme;
            data->DataType = dataType;
            data->ProtocolDataRequestValue = requestValue;
            data->ProtocolDataRequestSubValue = requestSubValue;
            data->ProtocolDataOffset = NativeMethods.SizeOfStorageProtocolSpecificData;
            data->ProtocolDataLength = (uint)dataLength;

            int error = NativeMethods.Ioctl(_disk, NativeMethods.IOCTL_STORAGE_QUERY_PROPERTY, buffer, total, buffer, total, out uint returned);
            if (error != 0)
                return new NvmeDataResult { Win32Error = error };

            // Validate the returned STORAGE_PROTOCOL_DATA_DESCRIPTOR exactly as the Microsoft sample does.
            var descriptor = (NativeMethods.STORAGE_PROTOCOL_DATA_DESCRIPTOR*)buffer;
            uint offset = descriptor->ProtocolSpecificData.ProtocolDataOffset;
            uint length = descriptor->ProtocolSpecificData.ProtocolDataLength;
            bool valid = returned >= NativeMethods.SizeOfStorageProtocolDataDescriptor
                && descriptor->Version == NativeMethods.SizeOfStorageProtocolDataDescriptor
                && descriptor->Size == NativeMethods.SizeOfStorageProtocolDataDescriptor
                && offset >= NativeMethods.SizeOfStorageProtocolSpecificData
                && length >= (uint)dataLength
                && (ulong)ProtocolDataStructOffset + offset + (ulong)dataLength <= returned
                && (ulong)ProtocolDataStructOffset + offset + (ulong)dataLength <= (ulong)total;
            if (!valid)
                return new NvmeDataResult { Win32Error = Win32IoException.ErrorInvalidData };

            byte[] payload = new ReadOnlySpan<byte>(buffer + ProtocolDataStructOffset + offset, dataLength).ToArray();
            return new NvmeDataResult { Win32Error = 0, Data = payload };
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    public NvmeCommandResult SendAdminCommand(NvmeAdminCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);
        ObjectDisposedException.ThrowIf(_disk.IsClosed, this);
        if (command.TimeoutSeconds <= 0)
            throw new ArgumentException("TimeoutSeconds must be > 0.", nameof(command));

        byte* buffer = (byte*)NativeMemory.AllocZeroed(ProtocolCommandBufferSize);
        try
        {
            var pc = (NativeMethods.STORAGE_PROTOCOL_COMMAND*)buffer;
            pc->Version = NativeMethods.STORAGE_PROTOCOL_STRUCTURE_VERSION;
            pc->Length = NativeMethods.SizeOfStorageProtocolCommand;
            pc->ProtocolType = NativeMethods.ProtocolTypeNvme;
            pc->Flags = command.AdapterRequest ? NativeMethods.STORAGE_PROTOCOL_COMMAND_FLAG_ADAPTER_REQUEST : 0;
            pc->CommandLength = NativeMethods.STORAGE_PROTOCOL_COMMAND_LENGTH_NVME;
            pc->ErrorInfoLength = NativeMethods.NvmeErrorInfoLength;
            pc->DataToDeviceTransferLength = 0;
            pc->DataFromDeviceTransferLength = 0;
            pc->TimeOutValue = (uint)command.TimeoutSeconds;
            pc->ErrorInfoOffset = ErrorInfoOffset;
            pc->DataToDeviceBufferOffset = 0;
            pc->DataFromDeviceBufferOffset = 0;
            pc->CommandSpecific = NativeMethods.STORAGE_PROTOCOL_SPECIFIC_NVME_ADMIN_COMMAND;

            var nvme = (NativeMethods.NVME_COMMAND*)(buffer + NativeMethods.OffsetOfStorageProtocolCommandCommand);
            nvme->CDW0 = command.Opcode; // OPC in bits 0-7; FUSE/PSDT/CID left 0 (assigned by the driver)
            nvme->NSID = command.NamespaceId;
            nvme->CDW10 = command.Cdw10;
            nvme->CDW11 = command.Cdw11;
            nvme->CDW12 = command.Cdw12;
            nvme->CDW13 = command.Cdw13;
            nvme->CDW14 = command.Cdw14;
            nvme->CDW15 = command.Cdw15;

            int error = NativeMethods.Ioctl(_disk, NativeMethods.IOCTL_STORAGE_PROTOCOL_COMMAND, buffer, ProtocolCommandBufferSize,
                buffer, ProtocolCommandBufferSize, out uint returned);

            // ReturnStatus was zeroed before the call (0 = STORAGE_PROTOCOL_STATUS_PENDING, never "success"), so a
            // buffer the driver did not update cannot be mistaken for a successful command.
            _ = returned;
            return new NvmeCommandResult
            {
                Win32Error = error,
                ReturnStatus = pc->ReturnStatus,
                ErrorCode = pc->ErrorCode,
                FixedProtocolReturnData = pc->FixedProtocolReturnData,
            };
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }
}
