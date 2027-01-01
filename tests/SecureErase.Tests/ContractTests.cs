using SecureErase.Core;

namespace SecureErase.Tests;

/// <summary>Smoke tests for the frozen contracts (engine tests are added by the engine engineer).</summary>
public class ContractTests
{
    private static DiskInfo Disk(string serial = " S5GX-NX0T 123456A ", string model = "Samsung SSD 980", int index = 1) => new()
    {
        Index = index,
        DevicePath = $@"\\.\PhysicalDrive{index}",
        SizeBytes = 1_000_204_886_016,
        SerialNumber = serial,
        Model = model,
        BusType = BusType.Nvme,
    };

    [Fact]
    public void ConfirmationPhrase_UsesLastEightSerialCharacters()
    {
        Assert.Equal("ERASE-T123456A", ConfirmationPhrase.For(Disk()));
        Assert.True(ConfirmationPhrase.Matches(Disk(), "  ERASE-T123456A "));
        Assert.False(ConfirmationPhrase.Matches(Disk(), "erase-t123456a"));
        Assert.False(ConfirmationPhrase.Matches(Disk(), ""));
        Assert.False(ConfirmationPhrase.Matches(Disk(), null));
    }

    [Fact]
    public void ConfirmationPhrase_FallsBackToModelThenIndex()
    {
        Assert.Equal("ERASE-MSUNGSSD", ConfirmationPhrase.For(Disk(serial: "", model: "Samsung SSD")));
        Assert.Equal("ERASE-DISK7", ConfirmationPhrase.For(Disk(serial: " ", model: "", index: 7)));
    }

    [Fact]
    public void ProtectedDisk_HasKoreanReason()
    {
        var disk = Disk() with { IsBootDisk = true, HasPageFile = true };
        Assert.True(disk.IsProtected);
        Assert.Equal(DiskProtection.BootDisk | DiskProtection.PageFile, disk.Protection);
        Assert.Contains("Windows", disk.ProtectedReason);
        Assert.False(Disk().IsProtected);
        Assert.Equal("", Disk().ProtectedReason);
        Assert.True((Disk() with { BusType = BusType.StorageSpaces }).IsProtected);
    }

    [Fact]
    public void EraseMethod_MetadataIsConsistent()
    {
        Assert.Equal(10, EraseMethods.AllConcrete.Count);
        Assert.DoesNotContain(EraseMethod.Overwrite, EraseMethods.AutoPreferenceOrder);
        foreach (var method in Enum.GetValues<EraseMethod>())
        {
            Assert.True(EraseMethods.TryParseId(method.GetId(), out var parsed));
            Assert.Equal(method, parsed);
            Assert.False(string.IsNullOrWhiteSpace(method.GetDisplayName()));
        }
        Assert.Equal(EraseMethodFamily.Ata, EraseMethod.AtaSecurityErase.GetFamily());
        Assert.False(EraseMethod.Overwrite.IsFirmware());
    }

    [Fact]
    public void Factory_ThrowsOffWindows()
    {
        if (OperatingSystem.IsWindows()) return;
        Assert.Throws<PlatformNotSupportedException>(() => SecureEraseServiceFactory.CreateForCurrentPlatform());
    }

    [Fact]
    public void AlignedBuffer_IsAlignedAndZeroed()
    {
        using var buffer = new AlignedBuffer(8192, 4096);
        Assert.Equal(0, buffer.Pointer.ToInt64() % 4096);
        Assert.True(AlignedBuffer.IsAligned(buffer.Span, 4096));
        Assert.Equal(-1, buffer.Span.IndexOfAnyExcept((byte)0));
    }
}
