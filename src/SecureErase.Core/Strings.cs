using System.Globalization;

namespace SecureErase.Core;

/// <summary>
/// Central place for the Korean user-facing strings used by Core (polite 존댓말 style).
/// The class is <c>partial</c>: each area adds its own file (<c>Engine/Strings.Engine.cs</c>,
/// <c>Windows/Strings.Windows.cs</c>) instead of editing this one. CLI/GUI-only strings live in their own projects.
/// </summary>
public static partial class Strings
{
    public const string ProductName = "SecureErase";
    public const string NotImplementedYet = "이 기능은 아직 구현되지 않았습니다.";
    public const string WindowsOnly = "SecureErase는 Windows 10/11에서만 실행할 수 있습니다.";
    public const string NotElevated = "관리자 권한이 필요합니다. 관리자 권한으로 다시 실행해 주세요.";
    public const string UnknownModel = "알 수 없는 디스크";
    public const string Unknown = "알 수 없음";

    /// <summary>"디스크 N".</summary>
    public static string DiskLabel(int index) => $"디스크 {index.ToString(CultureInfo.InvariantCulture)}";

    /// <summary>Binary-unit size text, e.g. <c>931.5 GB</c> (1 GB = 2^30 bytes, matching Windows Explorer).</summary>
    public static string FormatSize(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB", "PB"];
        double value = Math.Max(0, bytes);
        int unit = 0;
        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }
        return unit == 0
            ? $"{value.ToString("0", CultureInfo.InvariantCulture)} {units[unit]}"
            : $"{value.ToString("0.0", CultureInfo.InvariantCulture)} {units[unit]}";
    }

    /// <summary>Duration text such as <c>1시간 5분</c>, <c>3분 20초</c>, <c>12초</c>.</summary>
    public static string FormatDuration(TimeSpan duration)
    {
        if (duration < TimeSpan.Zero) duration = TimeSpan.Zero;
        if (duration.TotalHours >= 1) return $"{(int)duration.TotalHours}시간 {duration.Minutes}분";
        if (duration.TotalMinutes >= 1) return $"{duration.Minutes}분 {duration.Seconds}초";
        return $"{duration.Seconds}초";
    }

    // ---- protection -------------------------------------------------------------------------------------------

    /// <summary>Korean sentence(s) for every set flag, joined with a space; empty for <see cref="DiskProtection.None"/>.</summary>
    public static string DescribeProtection(DiskProtection protection)
    {
        if (protection == DiskProtection.None) return "";
        var parts = new List<string>();
        if (protection.HasFlag(DiskProtection.SystemDisk)) parts.Add("시스템(부팅) 파티션이 있는 디스크입니다.");
        if (protection.HasFlag(DiskProtection.BootDisk)) parts.Add("현재 실행 중인 Windows가 설치된 디스크입니다.");
        if (protection.HasFlag(DiskProtection.PageFile)) parts.Add("페이지 파일 또는 최대 절전 모드 파일이 있는 디스크입니다.");
        if (protection.HasFlag(DiskProtection.RunningExecutable)) parts.Add("이 프로그램이 실행되고 있는 디스크입니다.");
        if (protection.HasFlag(DiskProtection.StorageSpacesVirtualDisk)) parts.Add("저장소 공간(Storage Spaces) 가상 디스크입니다.");
        if (protection.HasFlag(DiskProtection.StoragePoolMember)) parts.Add("저장소 풀에 속한 디스크입니다.");
        if (protection.HasFlag(DiskProtection.Clustered)) parts.Add("장애 조치 클러스터에 속한 디스크입니다.");
        if (protection.HasFlag(DiskProtection.StateUnknown))
            parts.Add("디스크의 파티션 구성, 장치 정보 또는 클러스터 상태를 읽지 못해 저장소 풀/클러스터 소속 여부를 확인할 수 없습니다.");
        return string.Join(" ", parts) + " 이 디스크는 보호되어 있어 삭제할 수 없습니다.";
    }

    // ---- methods ----------------------------------------------------------------------------------------------

    public static string MethodName(EraseMethod method) => method switch
    {
        EraseMethod.Auto => "자동 선택",
        EraseMethod.NvmeSanitizeCryptoErase => "NVMe Sanitize (암호화 삭제)",
        EraseMethod.NvmeSanitizeBlockErase => "NVMe Sanitize (블록 삭제)",
        EraseMethod.NvmeFormatCryptoErase => "NVMe Format (암호화 삭제)",
        EraseMethod.NvmeFormatUserDataErase => "NVMe Format (사용자 데이터 삭제)",
        EraseMethod.AtaSanitizeCryptoScramble => "ATA Sanitize (암호화 스크램블)",
        EraseMethod.AtaSanitizeBlockErase => "ATA Sanitize (블록 삭제)",
        EraseMethod.AtaSecurityEraseEnhanced => "ATA Security Erase (향상된 삭제)",
        EraseMethod.AtaSecurityErase => "ATA Security Erase (일반 삭제)",
        EraseMethod.WindowsReinitializeMedia => "Windows 미디어 다시 초기화 (IOCTL_STORAGE_REINITIALIZE_MEDIA)",
        EraseMethod.Overwrite => "드라이브 전체 덮어쓰기",
        _ => method.ToString(),
    };

    public static string PatternName(OverwritePattern pattern) => pattern switch
    {
        OverwritePattern.Zeros => "0x00 (0으로 채우기)",
        OverwritePattern.Ones => "0xFF (1로 채우기)",
        OverwritePattern.Random => "난수",
        _ => pattern.ToString(),
    };

    public static string VerifyModeName(VerifyMode mode) => mode switch
    {
        VerifyMode.None => "검증 안 함",
        VerifyMode.Sample => "샘플 검증",
        VerifyMode.Full => "전체 검증",
        _ => mode.ToString(),
    };

    public static string SanitizationLevelName(SanitizationLevel level) => level switch
    {
        SanitizationLevel.Clear => "Clear (NIST SP 800-88)",
        SanitizationLevel.Purge => "Purge (NIST SP 800-88)",
        _ => "보증 수준 없음",
    };

    public static string AvailabilityName(MethodAvailability availability) => availability switch
    {
        MethodAvailability.Available => "사용 가능",
        MethodAvailability.AvailableUnconfirmed => "시도 가능 (Windows가 거부할 수 있음)",
        MethodAvailability.Blocked => "차단됨",
        MethodAvailability.NotSupported => "지원하지 않음",
        _ => "확인할 수 없음",
    };

    /// <summary>Default Korean explanation for a block reason (erasers may append details).</summary>
    public static string BlockReasonText(CapabilityBlockReason reason) => reason switch
    {
        CapabilityBlockReason.None => "",
        CapabilityBlockReason.WrongProtocol => "이 디스크의 연결 방식에서는 사용할 수 없는 방법입니다.",
        CapabilityBlockReason.NotSupportedByDevice => "드라이브가 이 기능을 지원하지 않습니다.",
        CapabilityBlockReason.AtaSecurityFrozen => "드라이브의 ATA 보안 기능이 동결(frozen) 상태입니다. 일반 Windows에서는 해제할 수 없으며, WinPE로 부팅하거나 전원을 다시 연결해야 합니다.",
        CapabilityBlockReason.AtaSecurityLocked => "드라이브가 ATA 암호로 잠겨 있습니다.",
        CapabilityBlockReason.AtaSecurityEnabled => "드라이브에 이미 ATA 암호가 설정되어 있습니다. 이 도구가 설정한 암호가 아니므로 진행하지 않습니다.",
        CapabilityBlockReason.AtaSecurityCountExpired => "ATA 암호 시도 횟수가 초과되었습니다. 드라이브 전원을 껐다 켠 뒤 다시 시도해 주세요.",
        CapabilityBlockReason.AtaSanitizeFrozen => "드라이브의 Sanitize 기능이 동결(frozen) 상태입니다. 전원을 다시 연결한 뒤 시도해 주세요.",
        CapabilityBlockReason.SanitizeInProgress => "드라이브에서 이미 Sanitize 작업이 진행 중입니다.",
        CapabilityBlockReason.PreviousSanitizeFailed => "이전 Sanitize 작업이 실패한 상태입니다. Sanitize를 다시 성공시켜야 드라이브를 사용할 수 있습니다.",
        CapabilityBlockReason.RestrictedByOperatingSystem => "Microsoft 문서에 따르면 이 명령은 일반 Windows에서 차단될 수 있습니다(WinPE 전용). 시도해 볼 수는 있으며, 거부되면 데이터는 변경되지 않습니다.",
        CapabilityBlockReason.PassThroughUnavailable => "이 연결 방식(USB 브리지/RAID 등)에서는 드라이브에 명령을 직접 보낼 수 없습니다.",
        CapabilityBlockReason.ProbeFailed => "드라이브 정보를 읽지 못해 지원 여부를 확인할 수 없습니다.",
        CapabilityBlockReason.ReadOnly => "디스크가 읽기 전용(쓰기 금지) 상태입니다.",
        CapabilityBlockReason.MultipleNamespaces => Strings.NvmeMultipleNamespaces,
        _ => reason.ToString(),
    };

    // ---- stages / outcomes ------------------------------------------------------------------------------------

    public static string StageName(EraseStage stage) => stage switch
    {
        EraseStage.Validating => "안전 검사 중",
        EraseStage.Probing => "드라이브 기능 확인 중",
        EraseStage.PreparingDisk => "볼륨 잠금 및 분리 중",
        EraseStage.FirmwareErasing => "펌웨어 삭제 진행 중",
        EraseStage.Overwriting => "덮어쓰는 중",
        EraseStage.Verifying => "검증 중",
        EraseStage.Trimming => "TRIM 실행 중",
        EraseStage.Finalizing => "마무리 중",
        EraseStage.Completed => "완료",
        EraseStage.Failed => "실패",
        EraseStage.Canceled => "취소됨",
        _ => stage.ToString(),
    };

    public static string OutcomeName(EraseOutcome outcome) => outcome switch
    {
        EraseOutcome.Succeeded => "성공",
        EraseOutcome.Failed => "실패",
        EraseOutcome.Canceled => "취소됨",
        EraseOutcome.Refused => "거부됨",
        _ => outcome.ToString(),
    };

    public static string AttemptOutcomeName(AttemptOutcome outcome) => outcome switch
    {
        AttemptOutcome.Succeeded => "성공",
        AttemptOutcome.Failed => "실패",
        AttemptOutcome.NotAttempted => "시작되지 않음 (데이터 변경 없음)",
        AttemptOutcome.Canceled => "취소됨",
        _ => outcome.ToString(),
    };

    public static string VerificationName(VerificationOutcome outcome) => outcome switch
    {
        VerificationOutcome.NotRequested => "검증하지 않음",
        VerificationOutcome.Passed => "검증 통과",
        VerificationOutcome.Failed => "검증 실패",
        VerificationOutcome.Inconclusive => "검증 결과 불확실",
        _ => outcome.ToString(),
    };

    public static string TrimName(TrimOutcome outcome) => outcome switch
    {
        TrimOutcome.NotRequested => "요청하지 않음",
        TrimOutcome.Succeeded => "성공",
        TrimOutcome.NotSupported => "지원하지 않음",
        TrimOutcome.Failed => "실패",
        TrimOutcome.Skipped => "건너뜀",
        _ => outcome.ToString(),
    };

    // ---- safety -----------------------------------------------------------------------------------------------

    public const string DiskNotFound = "선택하신 디스크를 찾을 수 없습니다. 디스크 목록을 새로 고친 뒤 다시 선택해 주세요.";
    public const string IdentityMismatch = "디스크가 선택하신 것과 다릅니다(일련 번호, 모델 또는 용량이 바뀌었습니다). 디스크 목록을 새로 고친 뒤 다시 선택해 주세요.";
    public const string ReadOnlyDisk = "디스크가 읽기 전용(쓰기 금지) 상태여서 삭제할 수 없습니다.";
    public const string InvalidDisk = "디스크 크기 또는 섹터 크기를 확인할 수 없어 삭제할 수 없습니다.";

    /// <summary>Message for a wrong confirmation token; tells the required phrase.</summary>
    public static string ConfirmationMismatch(string requiredPhrase) =>
        $"확인 문구가 일치하지 않습니다. 삭제하시려면 \"{requiredPhrase}\"을(를) 정확히 입력해 주세요.";

    /// <summary>Prompt asking the user to type the phrase.</summary>
    public static string ConfirmationPrompt(string requiredPhrase) =>
        $"이 디스크의 모든 데이터가 영구적으로 삭제되며 복구할 수 없습니다. 계속하시려면 \"{requiredPhrase}\"을(를) 입력해 주세요.";

    // ---- errors -----------------------------------------------------------------------------------------------

    /// <summary>"{operation} 작업이 실패했습니다. (Win32 오류 {code}: {name})".</summary>
    public static string Win32Failure(string operation, int win32Error) =>
        $"{operation} 작업이 실패했습니다. (Win32 오류 {Win32ErrorText(win32Error)})";

    public static string VolumeLockFailed(string volumePath, int win32Error) =>
        $"볼륨 {volumePath}을(를) 잠글 수 없습니다. 이 볼륨의 파일을 사용 중인 프로그램을 모두 닫은 뒤 다시 시도해 주세요. (Win32 오류 {Win32ErrorText(win32Error)})";

    public static string DeviceCommandFailed(string command, DeviceStatus status) =>
        $"드라이브 명령 {command}이(가) 실패했습니다. ({status})";

    /// <summary>"5: 액세스가 거부되었습니다" for well-known codes, otherwise just the number.</summary>
    public static string Win32ErrorText(int code)
    {
        string? name = code switch
        {
            0 => "성공",
            1 => "지원하지 않는 기능입니다",
            2 => "장치를 찾을 수 없습니다",
            5 => "액세스가 거부되었습니다",
            13 => "데이터가 올바르지 않습니다",
            19 => "쓰기 금지된 미디어입니다",
            21 => "장치가 준비되지 않았습니다",
            23 => "데이터 오류(CRC)입니다",
            27 => "섹터를 찾을 수 없습니다",
            29 => "쓰기 오류입니다",
            30 => "읽기 오류입니다",
            31 => "장치가 작동하지 않습니다",
            32 => "다른 프로세스가 사용 중입니다",
            50 => "지원하지 않는 요청입니다",
            55 => "장치를 더 이상 사용할 수 없습니다",
            87 => "매개 변수가 올바르지 않습니다",
            121 => "시간이 초과되었습니다",
            317 => "저장소 드라이버가 명령을 차단했습니다",
            1117 => "I/O 장치 오류입니다",
            1167 => "장치가 연결되어 있지 않습니다",
            _ => null,
        };
        string number = code.ToString(CultureInfo.InvariantCulture);
        return name is null ? number : $"{number}: {name}";
    }
}
