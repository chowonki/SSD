namespace SecureErase.Core;

public static partial class SecureEraseServiceFactory
{
    static partial void ComposeService(PlatformServices platform, ref ISecureEraseService? service) =>
        service = new SecureEraseService(platform);
}
