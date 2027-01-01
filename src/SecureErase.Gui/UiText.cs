using SecureErase.Core;

namespace SecureErase.Gui;

/// <summary>Korean texts that exist only in the GUI (shared engine texts live in <see cref="Strings"/>).</summary>
internal static class UiText
{
    public const string MainTitle = "SecureErase - 드라이브 전체 보안 삭제";
    public const string DiskListCaption = "물리 디스크 목록";
    public const string Refresh = "새로 고침(&R)";
    public const string Help = "도움말(&H)";
    public const string Start = "삭제 시작(&S)...";
    public const string Close = "닫기";
    public const string Cancel = "취소";

    public const string ColIndex = "번호";
    public const string ColModel = "모델";
    public const string ColSerial = "일련 번호";
    public const string ColSize = "용량";
    public const string ColBus = "연결 방식";
    public const string ColMedia = "종류";
    public const string ColLetters = "드라이브 문자";
    public const string ColStatus = "상태";

    public const string MediaSsd = "SSD";
    public const string MediaHdd = "HDD";
    public const string StatusErasable = "삭제 가능";
    public const string StatusReadOnly = "읽기 전용 - 삭제할 수 없습니다.";
    public const string StatusOffline = "오프라인";
    public const string StatusProtectedPrefix = "보호됨: ";

    public const string DetailsGroup = "선택한 디스크";
    public const string VolumesGroup = "이 디스크의 볼륨 (삭제 시 모두 사라집니다)";
    public const string CapabilitiesGroup = "삭제 방법별 지원 여부";
    public const string NoDiskSelected = "위 목록에서 디스크를 선택해 주세요.";
    public const string NoVolumes = "(볼륨 없음)";
    public const string Probing = "드라이브 기능을 확인하는 중입니다...";

    public const string ColVolume = "볼륨";
    public const string ColLabel = "레이블";
    public const string ColFileSystem = "파일 시스템";
    public const string ColNotes = "비고";
    public const string ColMethod = "방법";
    public const string ColAvailability = "상태";
    public const string ColLevel = "보증 수준";
    public const string ColEstimate = "예상 시간";
    public const string ColReason = "사유";

    public const string NoteBoot = "Windows 설치 볼륨";
    public const string NoteSystem = "시스템(부팅) 파티션";
    public const string NotePageFile = "페이지/최대 절전 파일";
    public const string NoteExecutable = "이 프로그램이 실행 중인 볼륨";
    public static string NoteSpans(string disks) => $"다른 디스크에도 걸쳐 있음 (디스크 {disks})";

    public const string OptionsGroup = "삭제 설정";
    public const string MethodGroup = "삭제 방법";
    public const string MethodAuto = "자동 권장 (가장 강력한 펌웨어 삭제부터 시도)";
    public const string MethodOverwrite = "덮어쓰기 (드라이브 전체)";
    public const string MethodUnconfirmedSuffix = " - Windows가 거부할 수 있음";
    public const string MethodAutoUnavailable = "이 디스크에서 사용할 수 있는 삭제 방법이 없습니다.";
    public const string OverwriteGroup = "덮어쓰기 옵션";
    public const string PassesLabel = "덮어쓰기 방식:";
    public const string VerifyLabel = "검증:";
    public const string PresetZero1 = "0으로 1회";
    public const string PresetRandom1 = "난수로 1회";
    public const string PresetRandomZero2 = "난수 + 0으로 2회";
    public const string PresetThree = "3회 (난수 → 난수 → 0)";
    public const string TrimAfter = "덮어쓴 뒤 TRIM 실행 (SSD)";
    public const string FallbackToOverwrite = "펌웨어 삭제 실패 시 덮어쓰기로 대체";
    public const string ForceDismount = "사용 중인 볼륨도 강제로 분리 (열려 있는 파일은 손상됩니다)";

    public const string HintSelectDisk = "삭제할 디스크를 선택해 주세요.";
    public const string HintProtected = "보호된 디스크는 삭제할 수 없습니다.";
    public const string HintReadOnly = "읽기 전용 디스크는 삭제할 수 없습니다.";
    public const string HintProbing = "드라이브 기능 확인이 끝날 때까지 기다려 주세요.";
    public const string HintSelectMethod = "사용할 수 있는 삭제 방법을 선택해 주세요.";
    public const string HintReady = "준비되었습니다. '삭제 시작'을 누르면 확인 창이 표시됩니다.";
    public const string Loading = "디스크 목록을 읽는 중입니다...";
    public const string Planning = "삭제 계획을 확인하는 중입니다...";
    public static string DiskCount(int total, int erasable) => $"디스크 {total}개 중 {erasable}개를 삭제할 수 있습니다.";

    public static string EnumerationFailed(string detail) => $"디스크 목록을 읽지 못했습니다.\r\n\r\n{detail}";
    public static string PlanFailed(string detail) => $"삭제 계획을 만들지 못했습니다. 디스크에는 아무 작업도 하지 않았습니다.\r\n\r\n{detail}";
    public static string NoPlanSteps(string reasons) =>
        $"{Strings.PlanNoSteps}\r\n\r\n{reasons}".TrimEnd();

    public static string InfoSerial(string serial) => $"일련 번호: {(serial.Length > 0 ? serial : Strings.Unknown)}";
    public static string InfoFirmware(string fw) => $"펌웨어: {(fw.Length > 0 ? fw : Strings.Unknown)}";
    public static string InfoSectors(int logical, int physical) => $"섹터 크기(논리/물리): {logical}/{physical}바이트";
    public static string InfoPartitionStyle(string style, int count) => $"파티션 형식: {style} (파티션 {count}개)";
    public static string InfoTrim(string value) => $"TRIM: {value}";
    public const string Supported = "지원";
    public const string NotSupported = "지원 안 함";

    // ---- confirmation dialog ----
    public const string ConfirmTitle = "삭제 확인 - 되돌릴 수 없습니다";
    public const string ConfirmBanner = "경고: 이 디스크의 모든 데이터가 영구적으로 삭제됩니다!";
    public const string ConfirmSubBanner = "삭제된 데이터는 어떤 방법으로도 복구할 수 없습니다. 대상 디스크가 맞는지 다시 한 번 확인해 주세요.";
    public const string ConfirmTargetHeader = "■ 삭제 대상 디스크";
    public const string ConfirmVolumesHeader = "■ 함께 사라지는 볼륨 / 드라이브 문자";
    public const string ConfirmPlanHeader = "■ 실행 계획 (위에서부터 순서대로 시도합니다)";
    public const string ConfirmOverwriteHeader = "■ 덮어쓰기 옵션";
    public const string ConfirmWarningsHeader = "■ 주의 사항";
    public const string ConfirmLettersLabel = "드라이브 문자";
    public const string ConfirmNoLetters = "없음";
    public const string ConfirmForceDismountNote = "사용 중인 볼륨도 강제로 분리합니다.";
    public const string ConfirmInputLabel = "확인 문구 입력:";
    public const string ConfirmMatch = "확인 문구가 일치합니다.";
    public const string ConfirmNoMatch = "확인 문구를 대소문자까지 정확히 입력해 주세요.";
    public const string ConfirmGo = "삭제 시작";
    public static string ConfirmGoCountdown(int seconds) => $"삭제 시작 ({seconds}초)";
    public static string EstimatedDuration(string duration) => $"예상 소요 시간(첫 번째 방법): {duration}";
    public static string PassesSummary(string passes) => $"덮어쓰기 순서: {passes}";

    // ---- progress dialog ----
    public const string ProgressTitle = "삭제 진행 중";
    public const string ProgressStarting = "삭제를 준비하는 중입니다...";
    public const string LabelStage = "단계:";
    public const string LabelPass = "회차:";
    public const string LabelCurrent = "현재 단계 진행률:";
    public const string LabelSpeed = "속도:";
    public const string LabelRemaining = "남은 시간:";
    public const string LabelElapsed = "경과 시간:";
    public const string LabelOverall = "전체 진행률";
    public const string Dash = "-";
    public const string Calculating = "계산할 수 없음";
    public const string CancelErase = "삭제 취소(&C)";
    public const string CancelRequested = "취소 요청됨...";
    public const string CancelHint = "취소하면 이미 덮어쓴 부분은 복구되지 않으며, 나머지 데이터는 남게 됩니다.";
    public const string CancelNotPossibleFirmware =
        "펌웨어 삭제는 드라이브 내부에서 진행되므로 시작된 뒤에는 취소할 수 없습니다. 끝날 때까지 PC 전원을 끄거나 드라이브를 분리하지 마세요.";
    public const string CancelPending = "취소를 요청했습니다. 현재 작업 단위가 끝나는 대로 중단합니다.";
    public const string CancelConfirm =
        "삭제를 취소하시겠습니까?\r\n\r\n이미 덮어쓴 부분은 복구되지 않으며, 디스크에는 삭제되지 않은 데이터가 남게 됩니다.";
    public const string CloseBlockedFirmware =
        "펌웨어 삭제가 진행 중이어서 지금은 창을 닫거나 취소할 수 없습니다.\r\n\r\n삭제가 끝날 때까지 PC 전원을 끄거나 드라이브를 분리하지 마세요.";
    public const string CloseBlockedCanceling = "취소를 처리하는 중입니다. 잠시만 기다려 주세요.";
    public const string ShutdownBlockReason = "디스크 삭제가 진행 중입니다. 지금 종료하면 드라이브를 사용할 수 없게 될 수 있습니다.";
    public const string SleepBlocked = "삭제가 끝날 때까지 PC가 절전 모드로 들어가지 않도록 설정했습니다.";
    public const string SleepBlockFailed = "절전 모드 방지를 설정하지 못했습니다. 삭제 중에 PC가 절전 모드로 들어가지 않도록 해 주세요.";
    public static string PerSecond(string size) => $"{size}/초";
    public static string PassOf(int pass, int count) => $"{pass}/{count}";
    public static string Percent(double value) => $"{value:0.0}%";
    public static string BytesOf(string done, string total) => $"{done} / {total}";

    // ---- result dialog ----
    public const string ResultTitle = "삭제 결과";
    public const string ResultSuccess = "삭제가 완료되었습니다";
    public const string ResultFailed = "삭제에 실패했습니다";
    public const string ResultCanceled = "삭제가 취소되었습니다";
    public const string ResultRefused = "삭제 요청이 거부되었습니다 (디스크는 변경되지 않았습니다)";
    public const string ResultNotErasedNote = "이 디스크의 데이터가 삭제되었다고 간주하지 마세요.";
    public const string ResultCriticalHeader = "반드시 확인해 주세요";
    public const string TabLog = "작업 기록";
    public const string TabReport = "보고서";
    public const string ColTime = "시각";
    public const string ColLevelLog = "수준";
    public const string ColStep = "단계";
    public const string ColMessage = "내용";
    public const string ColCodes = "상태 코드";
    public const string LevelInfo = "정보";
    public const string LevelWarning = "경고";
    public const string LevelError = "오류";
    public const string SaveText = "보고서 저장 (텍스트)...";
    public const string SaveJson = "보고서 저장 (JSON)...";
    public const string SaveFilterText = "텍스트 보고서 (*.txt)|*.txt";
    public const string SaveFilterJson = "JSON 보고서 (*.json)|*.json";
    public static string ReportSaved(string path) => $"보고서를 저장했습니다.\r\n{path}";
    public static string ReportSaveFailed(string detail) => $"보고서를 저장하지 못했습니다.\r\n\r\n{detail}";
    public const string ReportOnErasedDisk = "방금 삭제 작업을 한 디스크에는 보고서를 저장할 수 없습니다. 다른 드라이브를 선택해 주세요.";
    public static string ReportRenderFailed(string detail) => $"보고서를 만들지 못했습니다: {detail}";
    public static string ExecuteCrashed(string detail) =>
        "삭제 작업 중 예기치 않은 오류가 발생했습니다. 삭제가 완료되었다고 볼 수 없으며, 디스크의 데이터가 일부 변경되었을 수 있습니다.\r\n\r\n" + detail;

    // ---- startup / errors ----
    public const string AlreadyRunning = "SecureErase가 이미 실행 중입니다.";
    public static string StartupFailed(string detail) => $"SecureErase를 시작하지 못했습니다.\r\n\r\n{detail}";
    public static string UnhandledError(string detail) =>
        "예기치 않은 오류가 발생했습니다.\r\n\r\n" + detail +
        "\r\n\r\n삭제 작업이 진행 중이었다면 결과를 확인할 수 없습니다. 삭제가 완료되었다고 간주하지 마세요.";

    // ---- help ----
    public const string HelpTitle = "SecureErase 도움말";
    public static string HelpBody => string.Join("\r\n", new[]
    {
        "SecureErase는 물리 드라이브 '전체'를 복구할 수 없도록 지우는 도구입니다. 파일이나 파티션 단위 삭제는 지원하지 않습니다.",
        "",
        "■ 펌웨어 삭제 (Secure Erase / Sanitize)",
        "드라이브의 펌웨어가 직접 모든 저장 영역을 지웁니다. NVMe Sanitize, NVMe Format, ATA Sanitize, ATA Security Erase, Windows '미디어 다시 초기화'가 여기에 해당합니다.",
        "SSD의 여유 영역(오버프로비저닝)과 재할당된 블록까지 지울 수 있으며, NVMe/ATA Sanitize와 NVMe Format(보안 삭제)은 NIST SP 800-88의 'Purge' 수준에 해당합니다.",
        "암호화 삭제(Crypto Erase)와 대부분의 SSD 블록 삭제는 보통 몇 초에서 몇 분이면 끝납니다. 하지만 하드 디스크의 ATA Security Erase(그리고 일부 대용량 SSD의 블록 삭제)는 전체 덮어쓰기만큼, 즉 여러 시간이 걸릴 수 있고 그동안 진행률이 표시되지 않습니다. 계획에 표시되는 예상 시간을 확인해 주세요.",
        "일단 시작되면 취소할 수 없습니다. 진행률이 움직이지 않는 것처럼 보여도 진행 중에는 전원을 끄거나 드라이브를 분리하지 마세요.",
        "",
        "■ 덮어쓰기",
        "드라이브의 모든 섹터에 0 또는 난수를 기록합니다. 어떤 드라이브에서나 사용할 수 있지만 용량에 비례해 시간이 오래 걸립니다.",
        "SSD에서는 운영 체제가 접근할 수 없는 여유 영역과 재할당된 블록에 이전 데이터가 남을 수 있습니다. 따라서 SSD 덮어쓰기는 NIST SP 800-88의 'Purge'가 아니라 'Clear' 수준입니다. SSD는 가능하면 펌웨어 삭제를 사용해 주세요.",
        "덮어쓰기는 진행 중에 취소할 수 있지만, 이미 덮어쓴 부분은 복구되지 않습니다.",
        "",
        "■ Windows의 제한",
        "일반 Windows 10/11에서는 많은 펌웨어 삭제 명령(ATA Security Erase, NVMe Format 등)을 Windows 또는 저장소 드라이버가 차단합니다. 이 명령들은 대부분 Windows PE(WinPE)로 부팅했을 때만 허용됩니다.",
        "'Windows가 거부할 수 있음'으로 표시된 방법은 시도해 볼 수 있으며, 거부되면 디스크의 데이터는 변경되지 않습니다. '자동 권장'을 선택하면 거부된 경우 다음 방법을 차례로 시도합니다.",
        "ATA 보안 기능이 '동결(frozen)' 상태인 드라이브는 드라이브 전원을 다시 연결(핫플러그 또는 절전 후 복귀)해야 동결이 풀립니다. WinPE로 부팅하는 것만으로는 풀리지 않습니다.",
        "",
        "■ 시스템 디스크",
        "현재 실행 중인 Windows가 설치된 디스크, 부팅 파티션이 있는 디스크, 페이지 파일이 있는 디스크, 이 프로그램이 실행 중인 디스크는 삭제할 수 없으며 이를 해제하는 옵션도 없습니다.",
        "시스템 디스크를 지우려면 WinPE 또는 다른 PC에서 이 프로그램을 실행해 주세요.",
        "",
        "■ 결과 확인",
        "이 프로그램은 드라이브가 완료를 확인했거나 모든 섹터를 오류 없이 기록한 경우에만 '삭제 완료'로 표시합니다. 확인할 수 없는 경우는 모두 실패로 표시하니, 결과 창의 내용과 상태 코드를 확인해 주세요.",
        "결과 창에서 삭제 보고서를 텍스트 또는 JSON 파일로 저장할 수 있습니다.",
    });
}
