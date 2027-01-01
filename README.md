# SecureErase

Windows 10/11에서 **물리 드라이브 전체**를 안전하게 삭제하는 도구입니다. (C#, .NET 8)

- `SecureErase.exe` : WinForms GUI
- `secure-erase.exe` : 콘솔 CLI

두 실행 파일은 같은 Core 라이브러리를 사용하며, 기능은 두 가지뿐입니다.

1. **펌웨어 Secure Erase** : NVMe Sanitize / Format NVM, ATA Sanitize / ATA Security Erase, Windows `IOCTL_STORAGE_REINITIALIZE_MEDIA`
2. **드라이브 전체 덮어쓰기** : 0 또는 난수, 여러 회차, 선택적 읽기 검증, 이후 TRIM

파일·폴더·파티션 단위 삭제는 지원하지 않습니다. 항상 디스크 전체가 대상입니다.

> ## 경고: 데이터가 영구적으로 사라집니다
>
> - 선택한 디스크의 **모든 파티션과 데이터가 복구할 수 없게 삭제**됩니다. 실행 취소는 없습니다.
> - 디스크 번호(`PhysicalDriveN`)는 재부팅하거나 장치를 다시 연결하면 바뀔 수 있습니다. 실행 직전에 모델·일련번호·용량을 꼭 확인해 주세요.
> - 펌웨어 삭제는 **시작하면 취소할 수 없습니다.** 진행 중에 전원을 끄거나 케이블을 뽑으면 드라이브가 잠기거나 사용할 수 없게 될 수 있습니다.
> - 이 도구는 **아직 실제 하드웨어에서 검증되지 않았습니다.** 아래 "검증 상태"를 먼저 읽어 주세요. 중요한 장비에서는 테스트용 드라이브로 먼저 확인하시기 바랍니다.

## 요구 사항

- Windows 10 / 11 x64 (또는 같은 버전의 Windows PE)
- 관리자 권한. GUI(`SecureErase.exe`)는 `requireAdministrator` 매니페스트가 들어 있어 UAC 창이 표시됩니다. CLI(`secure-erase.exe`)는 스스로 권한을 올리지 않으므로 **관리자 권한 명령 프롬프트에서 실행**해야 하며, 그렇지 않으면 안내 문구를 출력하고 종료 코드 5로 끝납니다. (자동으로 권한을 올리면 새 콘솔 창이 열렸다가 결과·경고와 함께 바로 닫히기 때문입니다.)
- .NET 런타임 설치는 필요 없습니다. (self-contained 단일 실행 파일)

## 사용 방법

### GUI

`SecureErase.exe`를 실행합니다.

1. 목록에서 디스크를 선택합니다. 보호된 디스크(회색)는 이유만 확인할 수 있고 삭제할 수 없습니다.
2. 삭제 방법을 선택합니다. 이 디스크에서 쓸 수 없는 방법은 비활성화되고 이유가 표시됩니다. '자동 권장'에서 펌웨어 삭제가 모두 거부되었을 때 덮어쓰기로 넘어가게 하려면 해당 확인란을 직접 켜야 합니다(기본값: 꺼짐, CLI와 동일).
3. 덮어쓰기라면 회차(0 1회 / 난수 1회 / 난수+0 / 3회)와 검증 방식을 고릅니다.
4. [시작]을 누르면 삭제 대상이 다시 표시됩니다. 확인 문구(`ERASE-일련번호 끝 8자리`)를 직접 입력하고 5초를 기다려야 시작할 수 있습니다.
5. 완료 후 결과 창에서 단계별 로그를 확인하고 보고서(텍스트/JSON)를 저장할 수 있습니다.

### CLI

관리자 권한 명령 프롬프트에서 실행합니다. 인수 없이 실행하면 대화형 메뉴가 열립니다.

```bat
secure-erase list
secure-erase info 1
secure-erase erase 1 --method auto --dry-run
secure-erase erase 1 --method overwrite --passes random,zeros --verify full
secure-erase erase 2 --method auto --allow-fallback-overwrite --yes --confirm ERASE-5A3B9K2L --report D:\report.json
```

- `<디스크>`는 `list`에 표시되는 번호입니다. 드라이브 문자(`C:`)는 받지 않습니다.
- `--dry-run`은 실행 계획과 확인 문구만 보여 주고 아무것도 변경하지 않습니다.
- `--yes`와 `--confirm <확인 문구>`를 함께 주지 않으면 확인 문구를 직접 입력해야 합니다.
- `--yes`(비대화형)는 **일련번호가 있고 그 일련번호·확인 문구가 다른 디스크와 겹치지 않는 디스크**에서만 쓸 수 있습니다. 그렇지 않은 디스크는 번호가 바뀌었을 때 다른 디스크와 구별할 수 없으므로 종료 코드 3으로 거부하며, 대화형으로 실행해 디스크 정보를 직접 확인해야 합니다.
- 삭제가 진행되는 동안 CLI도 GUI와 마찬가지로 PC가 자동으로 절전 모드에 들어가지 않게 합니다. (덮개를 닫거나 전원 버튼으로 직접 절전시키는 것은 막지 못합니다.)
- `auto`는 기본적으로 덮어쓰기로 대체하지 않습니다. 대체를 허용하려면 `--allow-fallback-overwrite`를 지정합니다.
- 전체 옵션은 `secure-erase --help`를 참고해 주세요.

| 종료 코드 | 의미 |
|---|---|
| 0 | 삭제 성공 (검증된 경우에만) |
| 1 | 삭제 실패 |
| 2 | 명령줄 오류 |
| 3 | 안전 정책에 의해 거부 (보호된 디스크, 확인 문구 불일치 등) |
| 4 | 사용자가 취소 |
| 5 | 관리자 권한 없음 / 지원하지 않는 환경 |

## 삭제 방법

| `--method` | 동작 | 일반 Windows에서 | NIST |
|---|---|---|---|
| `nvme-sanitize-crypto`, `nvme-sanitize-block` | NVMe Sanitize (암호화 키 폐기 / 블록 삭제). 완료 여부를 Sanitize 상태 로그로 확인합니다. | Microsoft 문서상 WinPE에서만 허용됩니다. 일반 Windows에서는 대개 거부됩니다. | Purge |
| `nvme-format-crypto`, `nvme-format-user` | NVMe Format NVM (Secure Erase 설정 포함) | 위와 같습니다. | Purge |
| `ata-sanitize-crypto`, `ata-sanitize-block` | ATA Sanitize Device | 드라이버에 따라 거부될 수 있습니다. Sanitize가 동결(frozen)되어 있으면 사용할 수 없습니다. | Purge |
| `ata-security-enhanced`, `ata-security` | ATA Security Erase Unit. 임시 암호를 설정한 뒤 삭제합니다. | 일반 Windows는 이 명령을 차단합니다. BIOS가 보안 기능을 동결한 경우도 많습니다. 사실상 WinPE 전용입니다. | Clear |
| `reinitialize` | `IOCTL_STORAGE_REINITIALIZE_MEDIA`. Windows가 드라이브에 삭제를 요청합니다. | Windows 10 1607 이상에서 호출할 수 있지만 지원하는 장치가 제한적입니다. Microsoft는 삭제를 보장하지 않으므로, 이 도구는 읽기 검증이나 NVMe 로그로 확인된 경우에만 성공으로 처리합니다. | 알 수 없음 |
| `overwrite` | 디스크의 모든 섹터를 0/난수로 덮어쓰고, 선택에 따라 다시 읽어 검증한 뒤 TRIM을 보냅니다. | 항상 사용할 수 있습니다. (볼륨을 잠그고 분리할 수 있어야 합니다) | Clear |
| `auto` | 위 펌웨어 방법을 강한 순서대로 시도합니다. 덮어쓰기 대체는 명시적으로 허용한 경우에만 합니다. | | |

- 운영 체제가 명령을 거부하면 드라이브는 변경되지 않으며, 로그에 Win32 오류 코드가 남습니다.
- **WinPE 안내** : 펌웨어 삭제 대부분은 일반 Windows에서 차단됩니다. Windows PE(ADK로 만든 부팅 USB)로 부팅한 뒤 이 도구를 실행하면 허용되는 명령이 늘어납니다. 그래도 ATA 보안이 동결 상태이면 전원을 다시 연결(핫플러그 또는 절전 후 복귀)해야 할 수 있습니다.

### NIST SP 800-88의 Clear와 Purge

- **Clear** : 일반적인 읽기 명령으로는 복구할 수 없게 하는 수준입니다. 전체 덮어쓰기가 해당합니다. SSD는 예비 영역과 재할당된 블록에 덮어쓰기가 닿지 않으므로, SSD에서 덮어쓰기는 Clear 이상을 보장하지 못합니다.
- **Purge** : 실험실 수준의 복구 시도에도 견디는 수준입니다. 드라이브 펌웨어가 수행하는 Sanitize(블록 삭제, 암호화 삭제)가 해당합니다.
- 이 도구가 표시하는 등급은 "해당 방법이 성공했을 때 주장할 수 있는 최선"입니다. 펌웨어가 명령을 올바르게 구현했는지는 이 도구가 증명할 수 없습니다. 규정 준수 목적이라면 조직의 절차에 따라 별도로 확인해 주세요.

## 안전 장치

- 다음 디스크는 어떤 옵션으로도 삭제할 수 없습니다: 시스템/부팅 디스크, 페이지·최대 절전 파일이 있는 디스크, 이 도구가 실행 중인 디스크(실행 파일과 프로그램 폴더 모두), 저장소 공간(Storage Spaces) 가상 디스크와 풀 구성원, 클러스터 디스크. 판단에 필요한 정보를 얻지 못하면 보호하는 쪽으로 처리합니다: 파티션 구성·장치 정보·클러스터 상태를 읽지 못한 디스크, 해석할 수 없는 활성 페이지 파일 항목이 있는 경우(모든 디스크) 등.
- Windows나 이 도구가 **VHD/VHDX 가상 디스크 또는 ISO(CD-ROM 형식 볼륨) 안에서** 실행 중이면, 그 이미지 파일이 실제로 어느 디스크에 있는지 추적하지 않으므로 **모든 디스크를 보호**합니다(WinPE 제외). 이 경우 도구를 로컬 디스크나 USB 메모리에 복사해 실행해 주세요.
- 실행 직전에 디스크의 일련번호·모델·용량·버스와 파티션 테이블 식별자(GPT 디스크 GUID / MBR 서명)를 다시 읽어, 선택했던 디스크와 다르면 거부합니다. 대화형 메뉴에서 고른 디스크가 질문에 답하는 사이 바뀐 경우도 거부합니다.
- 디스크의 모든 볼륨을 잠그고 분리한 뒤에만 씁니다. 잠글 수 없으면 실패합니다. (강제 분리 옵션은 기본적으로 꺼져 있습니다)
- 장치가 확인해 주고 읽기 검증에서 기존 데이터가 발견되지 않은 경우에만 성공으로 보고합니다. 그 밖에는 모두 실패이며 종료 코드가 0이 아닙니다.
- 펌웨어 삭제 도중 상태를 알 수 없게 되면(시간 초과, Sanitize 상태 로그를 더 읽을 수 없음 등) 덮어쓰기로 넘어가지 않고 멈춘 뒤 경고를 표시합니다.
- 진행률 표시(콘솔·GUI)에서 발생한 오류는 삭제 결과에 영향을 주지 않습니다.
- 덮어쓰기 중 드라이브가 쓰기를 전혀 받아들이지 않는 상태가 이어지면(연속 64개 구간) 섹터 단위 재시도를 무한히 반복하지 않고 중단해 실패로 보고합니다. 쓰지 못한 영역이 남은 회차는 '완료된 회차'로 세지 않습니다.

## 제한 사항

- **시스템 디스크** : Windows가 실행 중인 디스크는 삭제할 수 없습니다. WinPE나 다른 PC에서 실행해 주세요.
- **USB 브리지 / RAID 컨트롤러** : 대부분 NVMe·ATA 명령을 드라이브까지 전달하지 않습니다. 이 경우 펌웨어 삭제는 사용할 수 없고 덮어쓰기만 가능합니다. USB-SATA 브리지에서는 SAT 터널로 ATA Security Erase를 시도하지만, 브리지가 결과 레지스터를 돌려주지 않으면 ATA Sanitize는 사용하지 않습니다.
- **ATA 보안 동결** : BIOS가 부팅 시 보안 기능을 동결하면 소프트웨어로 해제할 수 없습니다.
- **ATA Security Erase 중단** : 삭제 도중 전원이 끊기면 드라이브가 임시 암호 `AutoATAWindowsString12345678901`로 잠긴 채 남을 수 있습니다. 삭제 명령이 끝난 뒤 드라이브가 잠김 상태로 돌아오면 이 도구가 SECURITY UNLOCK을 한 번 시도한 뒤 암호를 해제합니다(동결되었거나 시도 횟수가 소진된 경우에는 시도하지 않습니다). 그래도 해제하지 못하면 결과 창에 같은 암호가 경고로 표시됩니다.
- **ATA Security Erase 제한 시간 (30시간)** : Windows 패스스루 명령의 제한 시간은 최대 30시간(108,000초)으로 알려져 있어 그 이상은 30시간으로 줄여 보냅니다. 드라이브가 보고한 예상 삭제 시간이 30시간을 넘으면(대략 16TB급 이상의 HDD) 도중에 끊겨 암호가 남을 수 있으므로 아무 명령도 보내지 않고 이 방법을 건너뜁니다.
- **NVMe 네임스페이스가 여러 개인 컨트롤러** : Sanitize/Format이 다른 네임스페이스까지 지울 수 있어 펌웨어 삭제를 거부합니다. `reinitialize`도 같은 이유로 거부하며, 컨트롤러 정보를 읽지 못한 경우에도 사용하지 않습니다. 단, RAID/VMD 드라이버 뒤에 있어 NVMe로 보이지 않는 드라이브는 이 검사를 할 수 없습니다.
- **NVMe Format** : 확장 LBA 형식 인덱스(NVMe 2.0, LBA 형식 16개 초과)를 쓰는 네임스페이스는 현재 블록 크기를 유지한다고 보장할 수 없어 Format을 실행하지 않습니다(Sanitize는 가능). 네임스페이스 관리 기능이 있는 드라이브(NN > 1이지만 네임스페이스는 하나)에서는 NSID를 드라이버가 채워 준다고 가정하고 명령을 보내는데, 이 가정은 확인되지 않았으며 드라이브가 거부하면 실패로 기록하고 다음 방법으로 넘어갑니다.
- 일련번호가 없고 모델·용량이 같은 디스크 두 개는 파티션 테이블 식별자(GPT 디스크 GUID / MBR 서명)로만 구별합니다. 초기화되지 않은(RAW) 디스크나 복제한 디스크끼리는 구별할 수 없습니다. 이런 디스크는 `--yes`로 삭제할 수 없습니다.
- 동적 디스크의 스팬/스트라이프 볼륨은 구성원 하나만 지워도 볼륨 전체가 손상됩니다.
- HPA/DCO로 숨겨진 영역은 덮어쓰기 대상에 포함되지 않습니다.
- 콘솔 창을 닫거나 Windows를 종료하면, 또는 사용자가 직접 PC를 절전시키면 CLI가 삭제 도중 멈추거나 종료됩니다.
- 검증 단계에서 읽기 오류가 나면 다시 시도한 뒤 읽을 수 없는 섹터만 골라 보고합니다. 읽을 수 없는 섹터가 하나라도 남으면 검증 실패입니다.

## 검증 상태

개발 환경은 Linux 컨테이너이며, 작성자는 **Windows 장비와 실제 드라이브에서 이 도구를 한 번도 실행하지 못했습니다.**

확인된 것:

- Linux에서 Windows x64용으로 교차 빌드 (경고 0, 오류 0), 두 실행 파일이 PE32+이고 매니페스트가 포함되어 있음 (GUI: requireAdministrator, CLI: asInvoker)
- 단위 테스트 473개 통과. 모두 가짜(fake) 디스크·전송 계층을 사용합니다: 덮어쓰기 엔진(512/4096 섹터, 오류 주입, 취소, 검증), ATA IDENTIFY·NVMe Identify·Sanitize 로그 해석, 방법 선택과 대체 규칙, 안전 정책, CLI 인수 해석과 종료 코드
- 네이티브 구조체의 크기·필드 오프셋과 IOCTL 코드 값이 Windows SDK 문서 값과 일치함 (레이아웃만 측정)
- Linux에서 CLI 도움말 출력과 "Windows 전용" 종료 경로

확인되지 않은 것:

- Windows에서의 실행 전체: 디스크 열거, 시스템/부팅/페이지 파일 디스크 판별, 볼륨 잠금·분리, 실제 섹터 쓰기·읽기·TRIM
- 실제 드라이브에 대한 모든 펌웨어 명령 (NVMe Sanitize/Format, ATA Sanitize/Security Erase, Reinitialize Media)과 각 드라이버(stornvme, storahci, USB 브리지)의 거부 코드
- WinPE에서의 동작과 보호 디스크 판별
- GUI 화면 배치와 고해상도(DPI) 표시, 콘솔의 한글 출력·진행 표시·Ctrl+C
- GitHub Actions(windows-latest) 빌드와 Windows에서의 테스트 실행
- 패스스루 제한 시간 30시간(108,000초) 상한: SDK 헤더나 Microsoft 문서에는 없고 포트 드라이버 검증 로직에 근거한 값입니다. `IOCTL_SCSI_PASS_THROUGH` / `IOCTL_ATA_PASS_THROUGH` 각각에서 실제 상한을 확인해야 합니다. (`IOCTL_STORAGE_PROTOCOL_COMMAND`와 Reinitialize Media의 제한 시간에는 상한을 적용하지 않았습니다.)
- `IOCTL_STORAGE_REINITIALIZE_MEDIA`가 NVMe에서 어떤 명령(Format/Sanitize)과 어떤 네임스페이스 범위로 변환되는지
- NN > 1인 단일 네임스페이스 NVMe에서 NSID 0으로 보낸 Format NVM을 StorNVMe가 어떻게 처리하는지, NVMe 오류 코드(Invalid Namespace 등)가 Windows에서 어떤 값으로 전달되는지
- `IOCTL_DISK_IS_CLUSTERED`가 지원되지 않는 드라이버 스택에서 돌려주는 오류 코드(1/50/87 이외의 실패는 "알 수 없음"으로 보고 디스크를 보호합니다). 정상 디스크가 보호된 것으로 표시되면 이 부분을 확인해 주세요.
- VHD 네이티브 부팅·ISO 마운트 상태의 보호 판정(FileBackedVirtual 버스 형식, DRIVE_CDROM), 절전 방지(SetThreadExecutionState), 콘솔 한글 입력(ReadConsoleW), QuickEdit 선택 중 진행 표시

## 빌드

.NET 8 SDK가 필요합니다.

```powershell
# Windows
.\build.ps1
```

```bash
# Linux (Windows용 교차 빌드)
./build.sh
```

두 스크립트 모두 테스트를 실행한 뒤 `publish/cli/secure-erase.exe`와 `publish/gui/SecureErase.exe`를 만듭니다. 직접 실행하려면 다음과 같이 합니다.

```bash
dotnet test SecureErase.sln -c Release
dotnet publish src/SecureErase.Cli -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o publish/cli
dotnet publish src/SecureErase.Gui -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o publish/gui
```

프로젝트 구성:

| 경로 | 내용 |
|---|---|
| `src/SecureErase.Core` | 모델, 삭제 엔진, 안전 정책, Windows 네이티브 계층 (`Windows/`) |
| `src/SecureErase.Cli` | 콘솔 CLI (`secure-erase.exe`) |
| `src/SecureErase.Gui` | WinForms GUI (`SecureErase.exe`) |
| `tests/SecureErase.Tests` | xUnit 테스트 |
