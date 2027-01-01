using System.Globalization;

namespace SecureErase.Core;

// Korean strings of the Windows native layer (step log messages of the disk session). All members are prefixed
// with "Win" so they cannot collide with the strings of other areas.
public static partial class Strings
{
    public static string WinVolumeOpenFailed(string volume, int win32Error) =>
        $"볼륨 {volume}을(를) 열 수 없습니다. (Win32 오류 {Win32ErrorText(win32Error)})";

    public static string WinVolumeLocked(string volume, int attempts) =>
        attempts <= 1
            ? $"볼륨 {volume}을(를) 잠갔습니다."
            : $"볼륨 {volume}을(를) 잠갔습니다. (시도 {attempts.ToString(CultureInfo.InvariantCulture)}회)";

    public static string WinVolumeLockFailed(string volume, int attempts, int win32Error) =>
        $"볼륨 {volume}을(를) 잠글 수 없습니다. 이 볼륨을 사용 중인 프로그램이 있습니다. " +
        $"(시도 {attempts.ToString(CultureInfo.InvariantCulture)}회, Win32 오류 {Win32ErrorText(win32Error)})";

    public static string WinVolumeLockSkippedForced(string volume, int win32Error) =>
        $"볼륨 {volume}을(를) 잠그지 못했지만 강제 분리 옵션에 따라 계속 진행합니다. 열려 있는 파일은 모두 무효화됩니다. " +
        $"(Win32 오류 {Win32ErrorText(win32Error)})";

    public static string WinVolumeDismounted(string volume) => $"볼륨 {volume}을(를) 분리했습니다.";

    public static string WinVolumeDismountFailed(string volume, int win32Error) =>
        $"볼륨 {volume}을(를) 분리할 수 없습니다. (Win32 오류 {Win32ErrorText(win32Error)})";

    public static string WinDiskOpened(string devicePath) => $"디스크 {devicePath}을(를) 독점 쓰기 모드로 열었습니다.";

    public static string WinDiskOpenFailed(string devicePath, int win32Error) =>
        $"디스크 {devicePath}을(를) 열 수 없습니다. (Win32 오류 {Win32ErrorText(win32Error)})";

    public static string WinDiskChangedBeforeOpen(string devicePath) =>
        $"디스크 {devicePath}이(가) 선택하신 디스크와 다릅니다. 안전을 위해 작업을 중단했으며 디스크의 데이터는 변경되지 않았습니다.";

    public static string WinDiskLengthUnavailable(string devicePath, int win32Error) =>
        $"디스크 {devicePath}의 크기를 확인할 수 없습니다. (Win32 오류 {Win32ErrorText(win32Error)})";

    public static string WinUnmappedVolumeWarning(string volume, int win32Error) =>
        $"볼륨 {volume}이(가) 어느 디스크에 있는지 확인할 수 없어 잠그지 않았습니다. 이 볼륨이 대상 디스크에 있다면 쓰기가 거부될 수 있습니다. " +
        $"(Win32 오류 {Win32ErrorText(win32Error)})";

    /// <summary>Explanation for a firmware command the Windows storage stack refused before it reached the drive
    /// (documented as WinPE-only, or blocked by the driver).</summary>
    public static string WinCommandBlockedByOs(string command, int win32Error) =>
        $"Windows가 {command} 명령을 드라이브로 전달하지 않고 차단했습니다. 이 명령은 일반 Windows에서는 제한되며 Windows PE(WinPE)로 " +
        $"부팅해야 사용할 수 있는 경우가 많습니다. 드라이브의 데이터는 변경되지 않았습니다. (Win32 오류 {Win32ErrorText(win32Error)})";
}
