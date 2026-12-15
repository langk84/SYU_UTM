# SYU_UTM EDR 에이전트

CLOUDV 운영 서버 기본 주소는 `https://115.68.195.250`입니다. 신규 사용자는 아래 자동화 스크립트를 사용합니다. 사용자가 enrollment code나 인증키를 입력하지 않으며, 장치별 자격증명은 현재 Windows 사용자 DPAPI로 저장됩니다.

## 신규 사용자 빠른 시작

배포 ZIP은 저장소 루트에서 `gradlew.bat edrAgentZip`으로 생성합니다. 결과는 `build/distributions/edr-agent.zip`이며, 소스 스크립트와 안내 문서만 포함합니다.

상위 `edr-agent` 폴더에서 다음 CMD를 번호 순서대로 사용합니다.

```text
01-check.cmd    서버 연결 확인
02-install.cmd  설치, 등록 승인 대기, 1회 시험
03-test.cmd     1회 시험
04-start.cmd    상시 실행(Ctrl+C로 종료)
05-reset.cmd    현재 사용자의 자격증명 삭제
```

`02-install.cmd`는 연결 확인, 등록 요청, 관리자 승인 대기, 1회 시험 실행을 순서대로 처리합니다. 관리자는 웹 화면의 **EDR > 장비 등록 승인**에서 요청을 승인합니다.

Windows endpoint에서 실행되는 최소 에이전트입니다. 서버의 활성 EDR 정책을 주기적으로 받아 파일·레지스트리를 검사하고, heartbeat와 탐지 결과를 Spring 서버로 보냅니다. 서버가 에이전트에서 명령을 실행하거나 파일을 삭제·격리하는 기능은 포함하지 않습니다.

프로세스 정책은 실행 파일명과 선택적인 전체 경로·SHA-256이 일치하는 프로세스를 탐지합니다. 응답 동작을 `탐지 후 프로세스 종료`로 설정하면 해당 PID만 강제 종료합니다. 다른 사용자나 관리자 권한으로 실행된 프로세스를 종료하려면 에이전트도 관리자 권한으로 실행해야 합니다. Windows 핵심 프로세스는 종료 대상으로 등록할 수 없습니다.

## 새 endpoint 등록

관리자 화면의 **EDR > 장비 등록 승인**에서 대기 요청을 확인하고 승인합니다. 세부 등록 스크립트만 따로 실행할 때는 다음과 같이 실행합니다.

```powershell
powershell -ExecutionPolicy Bypass -File .\01-install\02-configure-edr-enrollment.ps1 `
 -ServerUrl "https://utm.example:8443" -AgentName $env:COMPUTERNAME -Verbose
```

관리자가 승인하기 전에는 `/api/edr/agent/policies`, heartbeat, states가 모두 credential 인증 실패로 거부됩니다. 요청은 15분 후 만료되고, 같은 장비의 대기 요청 중복 생성은 거부됩니다. 관리자 화면에서 발급된 credential을 폐기할 수도 있습니다.

이후 에이전트는 `%LOCALAPPDATA%\SYU_UTM\edr-credential.dpapi`만 사용합니다. 자격증명 폐기는 로그인한 관리자가 다음 API로 수행하며 AWS 재시작이 필요하지 않습니다.

```bash
curl -X DELETE https://utm.example/api/edr/credentials/ENDPOINT-NAME
```

## 실행

PowerShell 5.1 이상에서 프로젝트의 `edr-agent` 폴더를 기준으로 실행합니다.

```powershell
$env:UTM_EDR_CONTROL_URL = "http://localhost:8080"
$env:UTM_EDR_NAME = $env:COMPUTERNAME
$env:UTM_EDR_IP = "192.168.0.31" # 자동 감지가 잘못될 때만 지정
$env:UTM_EDR_POLL_SECONDS = "10"
powershell -ExecutionPolicy Bypass -File .\02-run\01-edr-agent.ps1
```

Windows에서 창을 유지하며 실행하려면 상위 폴더의 `04-start.cmd`를 더블클릭합니다. `Ctrl+C` 또는 창을 닫으면 종료됩니다.

한 번만 점검하고 종료하려면 다음처럼 실행합니다.

```powershell
powershell -ExecutionPolicy Bypass -File .\02-run\02-test-edr-agent.ps1
```

환경 변수:

- `UTM_EDR_CONTROL_URL`: EDR 전용 제어 주소입니다. 기본값은 `https://115.68.195.250:8443`입니다. 운영 서버는 이 포트에서 EDR API만 공개합니다.
- `UTM_EDR_NAME`: 관리 장비 이름. 기본값은 Windows 컴퓨터 이름입니다.
- `UTM_EDR_IP`: 선택 사항. 기본적으로 서버 통신 경로의 실제 IPv4를 자동 감지하며, 다중 NIC·특수 VPN 환경에서만 명시합니다.
- `UTM_EDR_POLL_SECONDS`: 정책 확인 주기(5~3600초, 기본 10초).

관리자가 등록 요청을 승인하면 장비가 등록되며 heartbeat 수신 시 IP와 온라인 상태가 갱신됩니다.

에이전트가 실행되는 PC의 파일·레지스트리를 검사하므로, 정책의 파일 경로는 서버가 아닌 해당 endpoint 기준 경로입니다. 파일 정책의 검사값은 비워 둘 수 있고, `SHA256:<해시>` 형식이면 SHA-256 해시를 비교합니다.

정책의 검사 방식은 서버에서 `정확히 일치` 또는 `검사값 포함`으로 지정합니다. 예를 들어 Windows Time의 실제 `NtpServer` 값이 `time.windows.com,0x9`라면 검사값 `time.windows.com`, 검사 방식 `검사값 포함`으로 등록합니다. 에이전트에는 특정 정책명이나 NTP 값이 하드코딩되어 있지 않습니다.

## 운영 시 주의

- HTTPS 역방향 프록시 뒤에 배치하고 자격증명을 소스나 명령 기록에 남기지 마세요.
- 탐지 시 서버 방화벽에 자동 차단 정책을 생성합니다. 복구 상태는 장치별 유예 시간 이후 해제되며 EDR 제어 포트는 유지됩니다.
