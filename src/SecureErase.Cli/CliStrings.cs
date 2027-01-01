using System.Globalization;
using SecureErase.Core;

namespace SecureErase.Cli;

/// <summary>Korean user-facing strings that only the CLI needs (Core strings live in <see cref="Strings"/>).</summary>
public static class CliStrings
{
    private static string I(int value) => value.ToString(CultureInfo.InvariantCulture);

    public const string ExeName = "secure-erase";

    // ---- usage errors -------------------------------------------------------------------------------------------

    public static string UnknownCommand(string command) => $"알 수 없는 명령입니다: {command}";
    public static string UnknownOption(string option) => $"알 수 없는 옵션입니다: {option}";
    public static string OptionNotForCommand(string option, string command) => $"{option} 옵션은 '{command}' 명령에서 사용할 수 없습니다.";
    public static string DuplicateOption(string option) => $"{option} 옵션이 두 번 이상 지정되었습니다.";
    public static string MissingValue(string option) => $"{option} 옵션에 값이 필요합니다.";
    public static string UnexpectedValue(string option) => $"{option} 옵션에는 값을 지정할 수 없습니다.";
    public static string UnexpectedArgument(string argument) => $"예상하지 못한 인수입니다: {argument}";
    public const string DiskRequired = "디스크 번호를 지정해 주세요. 예: secure-erase info 1";
    public static string InvalidDisk(string text) =>
        $"디스크 번호가 올바르지 않습니다: {text} (예: 1 또는 PhysicalDrive1. 드라이브 문자는 사용할 수 없습니다.)";
    public const string MethodRequired = "--method 옵션으로 삭제 방법을 지정해 주세요. 예: --method auto";
    public static string UnknownMethod(string text) =>
        $"알 수 없는 삭제 방법입니다: {text}\n사용할 수 있는 값: {string.Join(", ", Enum.GetValues<EraseMethod>().Select(m => m.GetId()))}";
    public static string UnknownVerify(string text) => $"알 수 없는 검증 방식입니다: {text} (none, sample, full 중 하나를 지정해 주세요.)";
    public static string InvalidPasses(string token) =>
        $"--passes 값이 올바르지 않습니다: '{token}' (zeros, ones, random을 쉼표로 구분해 지정해 주세요. 예: random,random,zeros 또는 random*2,zeros)";
    public static string TooManyPasses(int max) => $"덮어쓰기 횟수는 최대 {I(max)}회까지 지정할 수 있습니다.";
    public const string FallbackOnlyWithAuto = "--allow-fallback-overwrite 옵션은 --method auto에서만 사용할 수 있습니다.";
    public static string OverwriteOptionNotApplicable(string option) =>
        $"{option} 옵션은 --method overwrite 또는 --method auto --allow-fallback-overwrite에서만 사용할 수 있습니다.";
    public const string YesRequiresConfirm = "--yes를 사용하려면 --confirm <확인 문구>도 함께 지정해야 합니다.";
    public const string ConfirmRequiresYes = "--confirm은 --yes와 함께 지정해야 합니다. (대화형으로 실행하시려면 두 옵션을 모두 빼 주세요.)";
    public const string UsageHint = "사용법은 'secure-erase --help'로 확인해 주세요.";
    public const string YesNeedsUniqueSerial =
        "이 디스크는 일련 번호가 없거나 다른 디스크와 확인 문구가 같아서 --yes(비대화형)로는 삭제할 수 없습니다. 디스크 번호는 다시 연결하거나 재부팅하면 바뀔 수 있어 다른 디스크가 삭제될 위험이 있습니다. --yes와 --confirm을 빼고 대화형으로 실행해 표시되는 디스크 정보를 직접 확인해 주세요.";
    public const string SleepBlockFailed =
        "절전 모드 방지를 설정하지 못했습니다. 삭제가 끝날 때까지 PC가 절전 모드로 들어가지 않도록 해 주세요.";
    public const string NonInteractiveNeedsConfirm =
        "입력이 콘솔이 아니어서 확인 문구를 물어볼 수 없습니다. 비대화형으로 실행하시려면 --yes와 --confirm <확인 문구>를 모두 지정해 주세요.";
    public const string MenuNeedsConsole = "대화형 메뉴는 콘솔에서만 사용할 수 있습니다.";
    public static string ReportPathInvalid(string path, string detail) => $"보고서 경로가 올바르지 않습니다: {path} ({detail})";
    public static string ReportDirectoryMissing(string directory) => $"보고서를 저장할 폴더가 없습니다: {directory}";
    public static string ReportOnTargetDisk(string path) =>
        $"보고서 경로({path})가 삭제할 디스크에 있습니다. 다른 디스크의 경로를 지정해 주세요.";

    // ---- help ---------------------------------------------------------------------------------------------------

    private static string MethodList() => string.Join("\n  ", Enum.GetValues<EraseMethod>().Select(m =>
        m.GetId().PadRight(24) + (m == EraseMethod.Auto ? "사용할 수 있는 가장 강력한 펌웨어 삭제 방법을 자동으로 선택합니다." : m.GetDisplayName())));

    public static string Help(string version) => $"""
        SecureErase {version} - 물리 드라이브 전체를 안전하게 삭제하는 도구입니다.

        사용법:
          secure-erase                         대화형 메뉴를 시작합니다.
          secure-erase list [--json]           물리 디스크 목록을 표시합니다.
          secure-erase info <디스크>            디스크 상세 정보와 사용할 수 있는 삭제 방법을 표시합니다.
          secure-erase erase <디스크> --method <방법> [옵션]
                                               디스크 전체를 삭제합니다.
          secure-erase --help | --version

        <디스크>는 'list'에 표시되는 번호입니다. (예: 1 또는 PhysicalDrive1)
        드라이브 문자(C:, D:)는 지정할 수 없습니다. 항상 물리 디스크 전체가 삭제됩니다.

        삭제 방법 (--method):
          {MethodList()}

        erase 옵션:
          --passes <목록>               덮어쓰기 패턴을 쉼표로 구분해 순서대로 지정합니다: zeros, ones, random
                                        (예: random,random,zeros 또는 random*2,zeros. 기본값: zeros)
          --verify none|sample|full     삭제 후 읽기 검증 방식입니다. (기본값: sample)
          --no-trim                     덮어쓰기 후 TRIM을 실행하지 않습니다.
          --allow-fallback-overwrite    auto에서 펌웨어 삭제를 사용할 수 없으면 전체 덮어쓰기로 대체합니다.
          --force-dismount              사용 중이라 잠글 수 없는 볼륨을 강제로 분리합니다.
          --dry-run                     실행 계획만 표시하고 디스크는 변경하지 않습니다.
          --yes --confirm <확인 문구>    확인 질문 없이 실행합니다. 두 옵션을 모두 지정해야 하며,
                                        확인 문구는 'info' 또는 '--dry-run'에서 확인할 수 있습니다.
          --report <경로>               삭제 보고서를 저장합니다. (.json이면 JSON, 그 밖에는 텍스트)
                                        삭제할 디스크가 아닌 다른 디스크의 경로여야 합니다.

        안전 장치:
          - Windows가 설치된 디스크, 부팅 디스크, 페이지 파일이 있는 디스크 등 보호된 디스크는
            어떤 옵션으로도 삭제할 수 없습니다.
          - 삭제가 검증된 경우에만 성공으로 보고합니다.
          - 펌웨어 삭제는 일단 시작되면 취소할 수 없습니다. 덮어쓰기는 Ctrl+C로 취소할 수 있습니다.

        종료 코드:
          0  성공                 1  삭제 실패            2  명령줄 오류
          3  안전 정책에 의해 거부  4  사용자가 취소        5  관리자 권한 없음 / 지원하지 않는 환경

        예:
          secure-erase list
          secure-erase info 1
          secure-erase erase 1 --method auto --dry-run
          secure-erase erase 1 --method overwrite --passes random,zeros --verify full
          secure-erase erase 2 --method auto --allow-fallback-overwrite --yes --confirm ERASE-5A3B9K2L --report D:\report.json
        """;

    // ---- list / info --------------------------------------------------------------------------------------------

    public const string NoDisks = "물리 디스크를 찾지 못했습니다.";
    public const string ColIndex = "번호";
    public const string ColModel = "모델";
    public const string ColSerial = "일련 번호";
    public const string ColSize = "용량";
    public const string ColBus = "연결";
    public const string ColMedia = "종류";
    public const string ColLetters = "드라이브 문자";
    public const string ColProtected = "보호 사유";
    public const string ColMethodId = "방법 ID";
    public const string ColMethod = "삭제 방법";
    public const string ColAvailability = "상태";
    public const string ColFreeze = "동결";
    public const string ColEstimate = "예상 시간";
    public const string ColLevel = "보증 수준";
    public const string ProtectedLegend = "보호 사유가 표시된 디스크는 삭제할 수 없습니다.";
    public const string Ssd = "SSD";
    public const string Hdd = "HDD";
    public const string None = "없음";

    public static string DiskNotFound(int index) => $"디스크 {I(index)}을(를) 찾을 수 없습니다. 'secure-erase list'로 번호를 확인해 주세요.";
    public const string LabelDevicePath = "장치 경로";
    public const string LabelMedia = "종류";
    public const string LabelPartitionStyle = "파티션 형식";
    public const string LabelState = "상태";
    public const string LabelVolumes = "볼륨";
    public const string LabelProtected = "보호됨";
    public const string LabelConfirmPhrase = "확인 문구";
    public static string SizeWithBytes(string size, long bytes) => $"{size} ({bytes.ToString("N0", CultureInfo.InvariantCulture)}바이트)";
    public static string PartitionCount(string style, int count) => $"{style}, 파티션 {I(count)}개";
    public const string StateRemovable = "이동식/외장";
    public const string StateReadOnly = "읽기 전용";
    public const string StateOffline = "오프라인";
    public const string StateDynamic = "동적 디스크";
    public const string StateOtherBootable = "다른 부팅 파티션 있음";
    public const string StateNormal = "정상";
    public const string NoVolumes = "(볼륨 없음)";
    public const string VolumeSpansOtherDisks = "다른 디스크에도 걸쳐 있음";
    public const string CapabilitiesTitle = "사용할 수 있는 삭제 방법:";
    public const string CapabilityReasonsTitle = "세부 사유:";
    public const string ProbeLogTitle = "기능 확인 중 발생한 문제:";
    public const string AtaSecurityTitle = "ATA 보안 상태:";
    public static string AtaSecurityLine(string supported, string enabled, string locked, string frozen, string expired, string enhanced) =>
        $"지원 {supported}, 암호 설정 {enabled}, 잠김 {locked}, 동결 {frozen}, 시도 횟수 초과 {expired}, 향상 모드 지원 {enhanced}";
    public const string FreezeNotFrozen = "아님";
    public const string FreezeFrozen = "동결됨";
    public const string Dash = "-";

    // ---- erase --------------------------------------------------------------------------------------------------

    public const string PlanTitle = "실행 계획:";
    public const string PlanSkippedTitle = "제외된 방법:";
    public const string WarningsTitle = "주의 사항:";
    public static string PlanEstimate(string duration) => $"예상 시간 {duration}";
    public const string OverwriteSettingsTitle = "덮어쓰기 설정:";
    public static string OverwriteSettings(string passes, string verify, string trim) => $"패턴 {passes} / 검증 {verify} / TRIM {trim}";
    public static string FirmwareVerifySetting(string verify) => $"펌웨어 삭제 후 검증: {verify}";
    public const string ForceDismountNotice = "잠글 수 없는 볼륨은 강제로 분리합니다(--force-dismount). 열려 있는 파일의 저장되지 않은 내용은 사라집니다.";
    public const string DryRunDone = "--dry-run: 실행 계획만 표시했습니다. 디스크는 변경되지 않았습니다.";
    public static string DryRunConfirmHint(string phrase) => $"실제로 삭제할 때 필요한 확인 문구: {phrase}";
    public const string RefusedTitle = "삭제 요청이 거부되었습니다. 디스크는 변경되지 않았습니다.";
    public const string BoxTitle = "경고: 아래 디스크의 모든 데이터가 영구적으로 삭제되며 복구할 수 없습니다!";
    public const string BoxVolumes = "삭제되는 볼륨:";
    public static string BoxMethod(string method) => $"삭제 방법: {method}";
    public const string BoxFirmwareNoCancel = "펌웨어 삭제는 시작되면 취소할 수 없습니다. 작업 중에는 전원을 끄거나 드라이브를 분리하지 마세요.";
    public const string ConfirmInput = "확인 문구 입력 (취소하시려면 그냥 Enter): ";
    public const string ConfirmCanceled = "취소했습니다. 디스크는 변경되지 않았습니다.";
    public const string Starting = "삭제를 시작합니다. 덮어쓰기는 Ctrl+C로 취소할 수 있습니다.";
    public const string CancelRequested = "취소를 요청했습니다. 진행 중인 쓰기를 마치는 대로 중단합니다. 잠시 기다려 주세요.";
    public const string CancelRequestedFirmware =
        "취소를 요청했습니다. 다만 펌웨어 삭제는 이미 시작되어 중단할 수 없습니다. 드라이브가 작업을 마칠 때까지 기다려 주세요. 전원을 끄거나 드라이브를 분리하지 마세요.";
    public const string CancelIgnoredFirmware =
        "Ctrl+C를 무시했습니다. 펌웨어 삭제는 중단할 수 없습니다. 드라이브가 작업을 마칠 때까지 기다려 주세요.";
    public const string CancelAlreadyRequested = "이미 취소를 요청했습니다. 안전하게 중단할 때까지 기다려 주세요.";

    public static string ProgressPass(int pass, int count) => $"{I(pass)}/{I(count)}회차";
    public const string ProgressIndeterminate = "진행 중";
    public static string ProgressOverall(string percent) => $"전체 {percent}";
    public static string ProgressRemaining(string duration) => $"남은 시간 약 {duration}";
    public static string ProgressElapsed(string duration) => $"경과 {duration}";

    public static string ResultHeader(string outcome) => $"결과: {outcome}";
    public static string ResultMethod(string method, string level) => $"사용된 방법: {method} / 보증 수준: {level}";
    public static string ResultVerification(string verification, string trim) => $"검증: {verification} / TRIM: {trim}";
    public static string ResultDuration(string duration) => $"소요 시간: {duration}";
    public const string ResultAttemptsTitle = "시도한 방법:";
    public const string ResultStateChanged = "주의: 디스크의 데이터 또는 상태가 이미 변경되었습니다.";
    public const string ResultProblemsTitle = "오류 및 경고 기록:";
    public const string CriticalWarningsTitle = "반드시 확인해 주세요:";
    public static string ReportSaved(string path) => $"보고서를 저장했습니다: {path}";
    public static string ReportSaveFailed(string path, string detail) =>
        $"보고서를 저장하지 못했습니다: {path} ({detail}) 보고서 내용을 아래에 표시합니다.";

    // ---- menu ---------------------------------------------------------------------------------------------------

    public const string MenuTitle = "SecureErase - 물리 드라이브 전체 삭제 도구";
    public const string MenuPickDisk = "삭제할 디스크 번호를 입력해 주세요 (r = 새로 고침, q = 종료): ";
    public static string MenuDiskProtected(string reason) => $"이 디스크는 보호되어 있어 삭제할 수 없습니다. {reason}";
    public const string MenuInvalidChoice = "올바른 값을 입력해 주세요.";
    public const string MenuPickMethod = "삭제 방법 번호를 입력해 주세요 (b = 디스크 다시 선택, q = 종료): ";
    public const string MenuMethodAuto = "자동 선택 (권장): 사용할 수 있는 가장 강력한 펌웨어 삭제 방법";
    public const string MenuUnavailableTitle = "사용할 수 없는 방법:";
    public const string MenuAskFallback = "펌웨어 삭제를 사용할 수 없으면 드라이브 전체 덮어쓰기로 대체할까요? (y/N): ";
    public const string MenuPickPasses =
        "덮어쓰기 패턴을 선택해 주세요.\n  1) 0으로 1회 (기본값)\n  2) 난수로 1회\n  3) 난수 2회 + 0으로 1회\n  또는 직접 입력 (예: random,ones,zeros)\n선택 [1]: ";
    public const string MenuPickVerify =
        "검증 방식을 선택해 주세요.\n  1) 샘플 검증 (기본값)\n  2) 전체 검증 (시간이 더 걸립니다)\n  3) 검증하지 않음\n선택 [1]: ";
    public const string MenuAskReport = "보고서를 저장할 경로를 입력해 주세요 (저장하지 않으려면 그냥 Enter): ";
    public const string MenuPressEnter = "Enter 키를 누르면 종료합니다.";
    public const string MenuBye = "종료합니다.";

    // ---- top level ----------------------------------------------------------------------------------------------

    public static string NotWired(string detail) => $"이 빌드에서는 실행할 수 없습니다. {detail}";
    public static string Unexpected(string detail) => $"예기치 않은 오류가 발생했습니다.\n{detail}";
}
