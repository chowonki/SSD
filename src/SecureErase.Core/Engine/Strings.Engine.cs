using System.Globalization;

namespace SecureErase.Core;

/// <summary>Korean strings used by the platform-neutral engine.</summary>
public static partial class Strings
{
    private static string N(long value) => value.ToString("N0", CultureInfo.InvariantCulture);
    private static string I(long value) => value.ToString(CultureInfo.InvariantCulture);

    public const string Yes = "예";
    public const string No = "아니요";

    // ---- general ----------------------------------------------------------------------------------------------

    public static string UnexpectedError(string detail) => $"예기치 않은 오류가 발생했습니다: {detail}";
    public const string CanceledBeforeStart = "사용자가 취소했습니다. 디스크의 데이터는 변경되지 않았습니다.";
    public static string CommandSent(string command) => $"{command} 명령을 보냈습니다.";
    public const string NoEraserForMethod = "이 방법을 실행할 구성 요소가 없습니다.";

    // ---- option validation ------------------------------------------------------------------------------------

    public const string OptionsMissing = "덮어쓰기 옵션이 지정되지 않았습니다.";
    public static string OptionsPassCount(int max) => $"덮어쓰기 횟수는 1회 이상 {I(max)}회 이하로 지정해 주세요.";
    public const string OptionsUnknownPattern = "알 수 없는 덮어쓰기 패턴이 지정되었습니다.";
    public const string OptionsUnknownVerify = "알 수 없는 검증 방식이 지정되었습니다.";
    public const string OptionsUnknownMethod = "알 수 없는 삭제 방법이 지정되었습니다.";
    public const string OptionsSampleCount = "검증 샘플 개수는 0 이상이어야 합니다.";
    public const string OptionsRetries = "재시도 횟수는 0 이상이어야 합니다.";
    public const string OptionsTimeout = "펌웨어 삭제 제한 시간은 0보다 커야 합니다.";
    public static string OptionsChunkSize(int physicalSectorSize, int max) =>
        $"I/O 크기는 0보다 크고 {N(max)}바이트 이하이며 물리 섹터 크기({I(physicalSectorSize)}바이트)의 배수여야 합니다.";

    // ---- overwrite --------------------------------------------------------------------------------------------

    public static string ProgressOverwriting(int pass, int passCount, string pattern) => $"덮어쓰는 중입니다 ({I(pass)}/{I(passCount)}회차, {pattern})";
    public static string ProgressVerifying(string mode) => $"검증하는 중입니다 ({mode})";
    public const string ProgressTrimming = "TRIM을 실행하는 중입니다";
    public static string OverwritePassDone(int pass, int passCount) => $"{I(pass)}/{I(passCount)}회차 덮어쓰기와 캐시 비우기를 마쳤습니다.";
    public static string OverwritePassDoneWithErrors(int pass, int ranges, long bytes) =>
        $"{I(pass)}회차에서 쓰지 못한 영역이 {I(ranges)}개({N(bytes)}바이트) 있습니다.";
    public static string OverwriteWriteError(long offset, int length, int win32Error) =>
        $"오프셋 {N(offset)}에서 {N(length)}바이트 쓰기에 실패했습니다. 다시 시도한 뒤 섹터 단위로 나누어 씁니다. (Win32 오류 {Win32ErrorText(win32Error)})";
    public static string OverwriteFatalWrite(long offset, int win32Error) =>
        $"오프셋 {N(offset)}에서 쓰기를 계속할 수 없어 작업을 중단했습니다. 디스크가 분리되었거나 접근이 거부되었습니다. (Win32 오류 {Win32ErrorText(win32Error)})";
    public static string OverwriteStormDegraded(int chunks) =>
        $"연속된 {I(chunks)}개 구간에서 한 바이트도 기록하지 못했습니다. 쓰기가 다시 성공할 때까지 섹터 단위 재시도를 생략하고 구간 전체를 기록 실패로 처리합니다.";
    public static string OverwriteStormAborted(long offset, int chunks, int win32Error) =>
        $"연속된 {I(chunks)}개 구간에서 한 바이트도 기록하지 못해 오프셋 {N(offset)}에서 덮어쓰기를 중단했습니다. 드라이브가 쓰기를 받아들이지 않습니다. 이후 영역의 데이터는 그대로 남아 있습니다. (Win32 오류 {Win32ErrorText(win32Error)})";
    public static string OverwriteFlushFailed(int pass, int win32Error) =>
        $"{I(pass)}회차 후 쓰기 캐시를 비우지 못했습니다. 데이터가 디스크에 기록되었는지 보장할 수 없습니다. (Win32 오류 {Win32ErrorText(win32Error)})";
    public static string OverwriteUnwritten(int ranges, long bytes) =>
        $"덮어쓰지 못한 영역이 {I(ranges)}개({N(bytes)}바이트) 있습니다. 이 영역의 데이터는 남아 있을 수 있으므로 삭제가 완료되지 않았습니다.";
    public static string OverwriteVerifyFailed(int ranges, long bytes) =>
        $"검증에 실패했습니다. 기록한 내용과 다르거나 읽을 수 없는 영역이 {I(ranges)}개({N(bytes)}바이트) 있습니다.";
    public static string OverwriteTailRemainder(long bytes) =>
        $"디스크 크기가 섹터 크기의 배수가 아니어서 마지막 {N(bytes)}바이트를 덮어쓸 수 없습니다. 삭제가 완료되지 않았습니다.";
    public const string OverwriteFailedGeneric = "삭제가 완료되었음을 확인할 수 없습니다.";
    public const string OverwriteCanceledPartial = "사용자가 취소했습니다. 디스크의 일부는 이미 덮어써졌으며 나머지 데이터는 남아 있습니다.";
    public static string VerifyReadError(long offset, int length, int win32Error) =>
        $"오프셋 {N(offset)}에서 {N(length)}바이트를 읽지 못했습니다. (Win32 오류 {Win32ErrorText(win32Error)})";
    public static string VerifyReadFatal(long offset, int win32Error) =>
        $"검증 중 오프셋 {N(offset)}에서 디스크를 읽을 수 없어 중단했습니다. (Win32 오류 {Win32ErrorText(win32Error)})";
    public static string VerifyMismatch(long offset) => $"오프셋 {N(offset)}의 내용이 기록한 내용과 다릅니다.";
    public static string VerifyPassed(int chunks, long bytes) => $"검증을 통과했습니다. ({I(chunks)}개 구간, {N(bytes)}바이트 확인)";
    public const string HeadTailZeroed = "디스크의 처음과 끝 1MiB를 0으로 채웠습니다.";
    public static string HeadTailZeroFailed(int win32Error) =>
        $"난수 덮어쓰기와 검증은 완료되었지만 디스크의 처음/끝 영역을 0으로 채우지 못했습니다. Windows가 잘못된 파티션 정보를 표시할 수 있으니 디스크 관리에서 디스크를 초기화해 주세요. (Win32 오류 {Win32ErrorText(win32Error)})";
    public const string TrimDone = "디스크 전체에 TRIM을 요청했습니다.";
    public const string TrimNotSupported = "이 디스크는 TRIM을 지원하지 않습니다. 덮어쓰기 결과에는 영향이 없습니다.";
    public static string TrimFailed(int win32Error) => $"TRIM 요청이 실패했습니다. 덮어쓰기 결과에는 영향이 없습니다. (Win32 오류 {Win32ErrorText(win32Error)})";
    public const string TrimCanceled = "사용자가 취소하여 TRIM을 건너뛰었습니다. 덮어쓰기는 이미 완료되었습니다.";

    // ---- firmware: common -------------------------------------------------------------------------------------

    public static string ProgressFirmware(string method) => $"{method} 진행 중입니다. 전원을 끄거나 드라이브를 분리하지 마세요.";
    public static string ProgressFirmwareBlocking(string method) =>
        $"{method} 진행 중입니다. 드라이브가 진행률을 알려 주지 않으므로 완료될 때까지 기다려 주세요. 전원을 끄거나 드라이브를 분리하지 마세요.";
    public static string FirmwareConfirmed(string method) => $"드라이브가 {method} 완료를 확인했습니다.";
    public const string FirmwareStartUnconfirmed =
        "삭제 명령이 드라이브에 전달되었는지 확인할 수 없습니다. 데이터가 일부 변경되었을 수 있으며, 삭제가 완료되었다고 볼 수 없습니다.";
    public const string FirmwareStateUnknownWarning =
        "드라이브의 현재 상태를 확인할 수 없습니다. 삭제 작업이 드라이브 내부에서 계속 진행 중일 수 있으니 전원을 끄지 말고 충분히 기다린 뒤 드라이브 상태를 다시 확인해 주세요.";
    public const string SanitizeRunningDespiteError = "명령이 오류를 반환했지만 드라이브는 Sanitize가 진행 중이라고 보고합니다. 완료될 때까지 상태를 확인합니다.";
    public const string SanitizeFailedByDevice = "드라이브가 Sanitize 작업이 실패했다고 보고했습니다.";
    public const string SanitizeNotConfirmed = "Sanitize가 끝났지만 드라이브가 정상 완료를 보고하지 않았습니다. 삭제가 완료되었다고 볼 수 없습니다.";
    public const string SanitizeStatusLost = "Sanitize 진행 상태를 더 이상 읽을 수 없습니다. 삭제가 완료되었는지 확인할 수 없습니다.";
    public static string SanitizeTimeout(string limit) => $"제한 시간({limit}) 안에 삭제 작업이 끝나지 않았습니다. 삭제가 완료되었는지 확인할 수 없습니다.";
    public const string SanitizeFailureModeWarning =
        "드라이브가 Sanitize 실패 상태일 수 있습니다. 이 상태에서는 Sanitize를 다시 실행해 성공시키기 전까지 드라이브를 읽거나 쓸 수 없습니다.";
    public const string SanitizeStillRunningWarning =
        "Sanitize 작업이 드라이브 내부에서 아직 진행 중일 수 있습니다. 전원을 끄더라도 작업은 다시 이어지며, 끝나기 전에는 드라이브를 사용할 수 없습니다. 충분히 기다린 뒤 다시 확인해 주세요.";
    public const string SanitizeRetryAfterFailure =
        "이전 Sanitize 작업이 실패한 상태입니다. Sanitize를 다시 실행해 성공시키면 드라이브를 다시 사용할 수 있습니다.";

    // ---- firmware: ATA ----------------------------------------------------------------------------------------

    public const string AtaIdentifyFailed = "드라이브 정보(IDENTIFY DEVICE)를 읽지 못했습니다. 드라이브에는 아무 명령도 실행하지 않았습니다.";
    public const string AtaIdentifyFailedDirect = "IOCTL_ATA_PASS_THROUGH로 IDENTIFY DEVICE를 읽지 못했습니다.";
    public const string AtaIdentifyFailedSat = "SCSI(SAT) 경로로도 IDENTIFY DEVICE를 읽지 못했습니다.";
    public const string AtaUsingSat = "ATA 명령을 SCSI(SAT) 경로로 보냅니다.";
    public const string AtaSanitizeStatusFailed = "Sanitize 상태(SANITIZE STATUS EXT)를 읽지 못했습니다.";
    public const string AtaSanitizeStatusUnreadable =
        "이 연결 방식에서는 Sanitize 완료 여부를 나타내는 상태 값을 읽을 수 없습니다. 완료를 확인할 수 없으므로 Sanitize를 시작하지 않습니다.";
    public const string AtaSanitizeBlockedByOs = "Windows 또는 저장소 드라이버가 ATA Sanitize 명령을 차단했습니다. (일반 Windows에서는 WinPE에서만 허용됩니다.)";
    public static string AtaSanitizeStatusLine(string detail) => $"Sanitize 상태: {detail}";
    public static string AtaSecurityStateLine(ushort word128) => $"ATA 보안 상태(IDENTIFY 워드 128): 0x{word128:X4}";
    public static string AtaCommandRejected(string command, string status) =>
        $"{command} 명령이 거부되었습니다. Windows가 차단했거나 드라이브가 명령을 받아들이지 않았습니다. ({status})";
    public const string AtaStateUnreadableAfterPassword =
        "암호 설정 명령을 보낸 뒤 드라이브 상태를 읽지 못했습니다. 드라이브에 암호가 설정되어 있을 수 있습니다.";
    public const string AtaStateUnreadableAfterErase =
        "삭제 명령을 보낸 뒤 드라이브 상태를 읽지 못했습니다. 삭제가 완료되었는지, 암호가 남아 있는지 확인할 수 없습니다.";
    public const string AtaEraseUnconfirmed =
        "SECURITY ERASE UNIT 명령의 결과를 확인하지 못했습니다. 드라이브의 암호는 해제되어 있지만 삭제가 완료되었다고 볼 수 없습니다.";
    public static string AtaEraseTooLongForPassThrough(string estimate, string limit) =>
        $"드라이브가 보고한 Security Erase 예상 시간({estimate})이 Windows 패스스루 명령의 최대 제한 시간({limit})보다 깁니다. 중간에 명령이 끊기면 드라이브가 암호가 설정된 채 남을 수 있으므로 시작하지 않습니다. 드라이브에는 아무 명령도 실행하지 않았습니다.";
    public static string PassThroughTimeoutClamped(string requested, string limit) =>
        $"요청한 명령 제한 시간({requested})이 Windows 패스스루 명령의 최대값보다 커서 {limit}(으)로 줄였습니다.";
    public const string AtaPasswordRemoved = "이 프로그램이 설정했던 ATA 암호를 다시 해제했습니다.";
    public const string AtaPasswordNotRemoved = "이 프로그램이 설정한 ATA 암호를 해제하지 못했습니다.";
    public static string AtaPasswordWarning(string password) =>
        $"중요: 드라이브에 ATA 사용자 암호가 설정된 채로 남아 있을 수 있습니다. 전원을 껐다 켜면 드라이브가 잠겨 읽기/쓰기가 불가능해집니다. 암호는 \"{password}\"(ASCII 31자, 나머지는 0x00으로 채운 32바이트)입니다. 이 암호로 SECURITY UNLOCK / SECURITY DISABLE PASSWORD를 실행하거나 Security Erase를 다시 실행하면 해제할 수 있습니다. 이 암호를 반드시 기록해 두세요.";

    // ---- firmware: NVMe ---------------------------------------------------------------------------------------

    public const string NvmeIdentifyFailed = "NVMe 컨트롤러 정보(Identify Controller)를 읽지 못했습니다.";
    public const string NvmeIdentifyNamespaceFailed = "NVMe 네임스페이스 정보(Identify Namespace)를 읽지 못했습니다.";
    public const string NvmeSanitizeLogFailed = "Sanitize 상태 로그(로그 페이지 0x81)를 읽지 못했습니다. 완료를 확인할 수 없으므로 Sanitize를 시작하지 않습니다.";
    public const string NvmeMultipleNamespaces =
        "이 NVMe 컨트롤러에 네임스페이스가 둘 이상 있거나 하나뿐임을 확인할 수 없습니다. 이 방법은 다른 네임스페이스(다른 디스크로 보이는 영역)까지 모두 삭제할 수 있으므로 실행하지 않습니다.";
    public const string NvmeExtendedLbaFormat =
        "이 네임스페이스는 확장 LBA 형식 인덱스(NVMe 2.0, 형식 16개 초과)를 사용합니다. 현재 블록 크기를 그대로 유지한다고 보장할 수 없으므로 NVMe Format은 실행하지 않습니다.";
    public static string NvmeSanitizeStatusLine(string detail) => $"Sanitize 상태 로그: {detail}";
    public static string NvmeSanitizeRefused(string direct, string scsi) =>
        $"Windows가 NVMe Sanitize 명령을 거부했습니다. 데이터는 변경되지 않았습니다. (직접 명령: {direct} / SCSI SANITIZE: {scsi})";
    public static string NvmeFormatRefused(string status) =>
        $"Windows가 NVMe Format 명령을 거부했습니다(일반 Windows에서는 WinPE에서만 허용됩니다). 데이터는 변경되지 않았습니다. ({status})";
    public static string NvmeFormatFailed(string status) => $"NVMe Format 명령이 실패했습니다. 데이터가 일부 변경되었을 수 있습니다. ({status})";

    // ---- firmware: reinitialize -------------------------------------------------------------------------------

    public const string ReinitializeOsTooOld = "이 Windows 버전은 IOCTL_STORAGE_REINITIALIZE_MEDIA를 지원하지 않습니다(Windows 10 1607 이상 필요).";
    public const string ReinitializeUnconfirmed =
        "드라이브와 드라이버가 이 기능을 지원하는지는 실행해 보아야 알 수 있습니다. 거부되면 데이터는 변경되지 않습니다. Microsoft는 이 명령의 삭제 결과를 보증하지 않으므로, 삭제 전후의 데이터를 비교해 확인된 경우에만 성공으로 처리합니다.";
    public static string ReinitializeRefused(string error) => $"Windows 또는 드라이브가 미디어 다시 초기화 요청을 거부했습니다. 데이터는 변경되지 않았습니다. (Win32 오류 {error})";
    public static string ReinitializeFailed(string error) => $"미디어 다시 초기화 요청이 실패했습니다. 데이터가 일부 변경되었을 수 있습니다. (Win32 오류 {error})";
    public const string ReinitializeNvmeLogConfirmed = "NVMe Sanitize 상태 로그가 이번 작업의 정상 완료를 보고합니다.";
    public const string ReinitializeUnconfirmedResult =
        "Windows는 요청이 성공했다고 응답했지만, 실제로 데이터가 삭제되었는지 확인할 수 없습니다(Microsoft는 이 명령의 결과를 보증하지 않습니다). 성공으로 처리하지 않습니다.";

    // ---- firmware read-back verification ----------------------------------------------------------------------

    public static string BaselineCaptured(int samples, int informative) =>
        $"삭제 전 샘플 {I(samples)}개를 읽었습니다. 이 중 비교 가능한 데이터가 있는 샘플은 {I(informative)}개입니다.";
    public static string FirmwareSampleUnchanged(long offset) => $"오프셋 {N(offset)}의 데이터가 삭제 전과 동일합니다.";
    public static string FirmwareVerifyFailed(int unchanged) =>
        $"드라이브는 삭제 완료를 보고했지만 샘플 {I(unchanged)}개의 데이터가 삭제 전과 동일하게 남아 있습니다. 삭제가 이루어지지 않았습니다.";
    public static string FirmwareVerifyPassed(int changed) => $"삭제 후 검증을 통과했습니다. (삭제 전 데이터가 있던 샘플 {I(changed)}개가 모두 바뀌었습니다.)";
    public static string FirmwareVerifyUnreadable(int unreadable) =>
        $"삭제 후 읽을 수 없는 영역이 {I(unreadable)}개 있어 검증 결과가 불확실합니다. (암호화/블록 삭제 직후에는 규격상 읽기 오류가 날 수 있습니다.)";
    public const string FirmwareVerifyBlankBaseline = "삭제 전에 비교할 만한 데이터가 샘플에 없어(빈 디스크) 읽기 검증으로는 삭제 여부를 판단할 수 없습니다.";
    public const string FirmwareVerifyCanceled = "사용자가 취소하여 삭제 후 검증을 끝내지 못했습니다. 펌웨어 삭제 자체는 드라이브가 완료를 확인했습니다.";

    // ---- planner ----------------------------------------------------------------------------------------------

    public static string PlanFirstChoice(string method) => $"이 드라이브에서 사용할 수 있는 가장 강력한 방법입니다: {method}";
    public static string PlanNextChoice(string method) => $"앞의 방법이 거부되면 시도합니다: {method}";
    public static string PlanExplicit(string method) => $"직접 선택하신 방법입니다: {method}";
    public const string PlanOverwriteOnly = "사용할 수 있는 펌웨어 삭제 방법이 없어 드라이브 전체를 덮어씁니다.";
    public const string PlanOverwriteFallback = "펌웨어 삭제 방법이 모두 거부되면 드라이브 전체를 덮어씁니다.";
    public const string PlanOverwriteFallbackDisabled = "덮어쓰기로 대체하지 않도록 설정되어 있습니다.";
    public const string PlanNoFirmwareMethod = "이 드라이브에서는 펌웨어 삭제(Secure Erase)를 사용할 수 없어 덮어쓰기로 진행합니다.";
    public const string PlanNoSteps = "이 디스크에서 실행할 수 있는 삭제 방법이 없습니다.";
    public static string PlanFirstStepUnconfirmed(string method) =>
        $"{method}은(는) Windows가 거부할 수 있습니다. 거부되면 데이터는 변경되지 않으며 다음 방법으로 넘어갑니다.";
    public const string PlanFallbackNotice = "펌웨어 삭제가 시작되지 못하거나 확인되지 않으면 드라이브 전체 덮어쓰기로 이어서 진행합니다. 시간이 오래 걸릴 수 있습니다.";

    // ---- warnings ---------------------------------------------------------------------------------------------

    public const string WarnDynamicDisk = "동적 디스크입니다. 이 디스크의 볼륨이 다른 디스크에 걸쳐 있을 수 있으며, 그 볼륨들도 함께 손상됩니다.";
    public static string WarnSpanningVolumes(string volumes, string otherDisks) =>
        $"다음 볼륨은 다른 디스크({otherDisks})에도 걸쳐 있습니다. 이 디스크를 삭제하면 볼륨 전체를 사용할 수 없게 됩니다: {volumes}";
    public const string WarnOtherBootable = "이 디스크에 다른 운영 체제의 부팅 파티션(EFI 시스템 파티션 또는 활성 파티션)이 있는 것으로 보입니다. 삭제하면 해당 운영 체제로 부팅할 수 없습니다.";
    public static string WarnRemoteOrVirtual(string bus) => $"이 디스크는 가상 또는 네트워크 디스크({bus})입니다. 실제 저장 장치의 데이터가 물리적으로 삭제된다는 보장이 없습니다.";
    public const string WarnRaid = "이 디스크는 RAID 컨트롤러를 통해 연결되어 있습니다. 실제 물리 드라이브가 아닌 논리 볼륨일 수 있습니다.";
    public const string WarnRemovable = "이동식 또는 외장 드라이브입니다. 삭제 중에는 절대로 분리하지 마세요.";
    public const string WarnOffline = "디스크가 오프라인 상태입니다.";
    public static string WarnVolumesLost(string volumes) => $"다음 볼륨의 모든 데이터가 삭제됩니다: {volumes}";
    public const string WarnSsdOverwrite =
        "SSD를 덮어쓰면 예비 영역과 재할당된 블록의 데이터는 지워지지 않습니다(NIST SP 800-88 'Clear' 수준). 가능하면 펌웨어 삭제(Sanitize/Secure Erase)를 사용해 주세요.";
    public const string WarnUnknownMediaOverwrite =
        "이 디스크가 SSD인지 확인할 수 없습니다. SSD라면 덮어쓰기로는 예비 영역의 데이터가 지워지지 않습니다(NIST SP 800-88 'Clear' 수준).";
    public const string WarnNvmeSanitizeWholeSubsystem = "NVMe Sanitize는 이 드라이브(컨트롤러)의 모든 네임스페이스를 삭제합니다.";
    public const string WarnAtaSecurityErase =
        "ATA Security Erase는 진행 중 임시 암호를 드라이브에 설정합니다. 도중에 전원이 꺼지면 드라이브가 잠길 수 있으니 전원과 연결을 유지해 주세요.";
    public const string WarnFirmwareNoCancel = "펌웨어 삭제는 일단 시작되면 취소할 수 없습니다.";
    public const string WarnReinitialize = "Microsoft는 '미디어 다시 초기화' 명령의 삭제 결과를 보증하지 않습니다. 삭제가 확인되지 않으면 실패로 처리합니다.";

    // ---- service ----------------------------------------------------------------------------------------------

    public static string ProbeOpenFailed(string detail) => $"드라이브 기능을 확인하기 위해 디스크를 열지 못했습니다. {detail}";
    public static string LogValidated(string disk) => $"안전 검사를 통과했습니다: {disk}";
    public static string LogPlan(string steps) => $"실행 계획: {steps}";
    public static string LogPlanSkipped(string method, string availability, string reason) => $"제외된 방법: {method} — {availability}. {reason}";
    public static string LogStepStart(string method) => $"{method}을(를) 시작합니다.";
    public static string LogStepEnd(string method, string outcome) => $"{method} 결과: {outcome}";
    public static string LogFallbackBlocked(string method) => $"{method} 이후 드라이브 상태를 먼저 확인해야 하므로 다른 방법을 자동으로 시도하지 않습니다.";
    public const string LogSessionClosed = "디스크와 볼륨 잠금을 해제했습니다.";
    public const string LogLayoutDeleted = "파티션 정보를 제거했습니다.";
    public const string LogLayoutDeleteFailed = "파티션 정보를 제거하지 못했습니다. 삭제 결과에는 영향이 없습니다.";
    public const string LogPropertiesUpdated = "Windows에 디스크 정보를 다시 읽도록 요청했습니다.";
    public const string LogPropertiesUpdateFailed = "Windows에 디스크 정보 갱신을 요청하지 못했습니다. 삭제 결과에는 영향이 없습니다.";

    public static string ResultSucceeded(string method, string level, string verification) =>
        $"디스크 삭제를 완료했습니다. 사용한 방법: {method}. 보증 수준: {level}. 검증: {verification}.";
    public static string ResultFailed(string detail, bool stateChanged) =>
        "디스크 삭제에 실패했습니다. " + (detail.Length > 0 ? detail + " " : "")
        + (stateChanged
            ? "디스크의 데이터가 일부만 삭제되었을 수 있습니다. 데이터가 완전히 삭제되었다고 간주하지 마세요."
            : "디스크의 데이터는 변경되지 않았습니다.");
    public static string ResultCanceled(bool stateChanged) =>
        stateChanged
            ? "사용자가 작업을 취소했습니다. 디스크의 일부는 이미 삭제되었으며 나머지 데이터는 남아 있습니다."
            : "사용자가 작업을 취소했습니다. 디스크의 데이터는 변경되지 않았습니다.";
    public static string ResultNoUsableMethod(string reasons) =>
        "이 디스크에서 실행할 수 있는 삭제 방법이 없습니다. 디스크의 데이터는 변경되지 않았습니다." + (reasons.Length > 0 ? " " + reasons : "");
    public static string ResultPrepareFailed(string detail) => $"디스크를 삭제할 준비를 하지 못했습니다. 디스크의 데이터는 변경되지 않았습니다. {detail}";
    public const string ResultSessionNotExclusive = "디스크를 단독으로 열지 못했습니다. 디스크의 데이터는 변경되지 않았습니다.";
    public static string ResultSizeMismatch(long expected, long actual) =>
        $"열린 디스크의 크기({N(actual)}바이트)가 선택하신 디스크의 크기({N(expected)}바이트)와 다릅니다. 안전을 위해 중단했으며 데이터는 변경되지 않았습니다.";

    // ---- report -----------------------------------------------------------------------------------------------

    public const string ReportTitle = "SecureErase 디스크 삭제 보고서";
    public const string ReportResult = "결과";
    public const string ReportSummary = "요약";
    public const string ReportNotErasedNotice = "※ 이 보고서는 삭제 완료를 증명하지 않습니다. 디스크의 데이터가 삭제되었다고 간주하지 마세요.";
    public const string ReportSectionDisk = "[대상 디스크]";
    public const string ReportDisk = "디스크";
    public const string ReportModel = "모델";
    public const string ReportSerial = "일련 번호";
    public const string ReportFirmware = "펌웨어";
    public const string ReportSize = "용량";
    public const string ReportBus = "연결 방식";
    public const string ReportSectorSize = "섹터 크기(논리/물리)";
    public const string ReportSectionOperation = "[작업 내용]";
    public const string ReportRequestedMethod = "요청한 방법";
    public const string ReportMethodUsed = "성공한 방법";
    public const string ReportSanitizationLevel = "보증 수준";
    public const string ReportVerification = "검증";
    public const string ReportTrim = "TRIM";
    public const string ReportStarted = "시작 시각";
    public const string ReportFinished = "종료 시각";
    public const string ReportDuration = "소요 시간";
    public const string ReportStateChanged = "디스크 내용 변경 여부";
    public const string ReportSectionWarnings = "[반드시 확인해 주세요]";
    public const string ReportSectionAttempts = "[시도한 방법]";
    public const string ReportStatusCodes = "상태 코드";
    public const string ReportPasses = "완료한 회차";
    public const string ReportBytesWritten = "기록한 바이트";
    public const string ReportUnwrittenRanges = "덮어쓰지 못했거나 검증에 실패한 영역";
    public const string ReportSectionLog = "[작업 기록]";
}
