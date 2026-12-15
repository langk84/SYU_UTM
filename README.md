# SYU UTM

방화벽, EDR, SIEM을 하나의 웹 화면에서 관리하는 통합 위협 관리(UTM) 시스템입니다. 삼육대학교 캡스톤 프로젝트로 개발했습니다.

관리자가 웹에서 정책을 등록하면 리눅스 서버의 방화벽 수집기와 Windows PC의 EDR 에이전트가 정책을 받아 적용합니다. 수집된 로그는 SIEM 화면에서 함께 조회합니다.

## 주요 기능

| 영역 | 기능 |
|---|---|
| 통합 대시보드 | 최근 10초 패킷 그래프, CPU·메모리·디스크 사용률, 장비 상태, 최근 정책·차단·로그인 기록 |
| 방화벽 | 패킷 조회, 정책 등록·적용, 정책 충돌 확인, 정상 구동 보고, 우선순위 자동 정렬 |
| EDR | 장비 등록 승인, 정책 등록·적용, 최근 차단 세션, 탐지된 단말의 방화벽 자동 차단과 복구 |
| SIEM | 방화벽·EDR 로그 통합 조회, IP·CIDR 검색, 탐지 유형 분류, 10초 자동 갱신 |
| 계정 | 비밀번호 + OTP 로그인, 화면별 권한, 동시접속 제한, 비밀번호 만료, 접속 내역 |
| 화면 출력 | 출력물에 아이디·IP·출력 시각 표시, 출력 로그 저장 |

- **EDR 검사 대상:** 레지스트리, 파일, 프로세스, 시작 항목, Windows 방화벽, 공유 폴더, 클립보드
- **SIEM 탐지 유형:** LAND, PORT_SCAN, SYN_FLOOD, XMAS_SCAN, NULL_SCAN, SMURF, DNS_AMPLIFICATION, MARTIAN, DROP, NORMAL, EDR

## 동작 구조

```text
 관리자 브라우저                         Windows PC (edr-agent)
       │ HTTPS 443                             │ HTTPS 8443
       ▼                                       ▼
 ┌──────────────────────── Nginx ────────────────────────┐
 │                           │                           │
 │                           ▼                           │
 │              Spring Boot 앱 (127.0.0.1:8080)          │
 │              화면 · API · SIEM 조회 · H2 DB           │
 │                           ▲                           │
 │                           │ 정책 조회 / 패킷 로그     │
 │              방화벽 수집기 (firewall-agent.py)        │
 │                           │                           │
 │                           ▼                           │
 │                       iptables                        │
 └───────────────────── 리눅스 서버 ─────────────────────┘
```

1. 관리자가 방화벽 또는 EDR 정책을 등록하고 활성화합니다.
2. 수집기는 활성 방화벽 정책을 iptables 규칙으로 적용하고 패킷 로그를 서버로 보냅니다.
3. EDR 에이전트는 활성 정책으로 PC를 검사하고 탐지·복구 상태를 서버로 보냅니다.
4. EDR이 위반을 탐지하면 서버가 해당 단말 IP의 방화벽 차단 정책을 만들고, 복구되면 유예 시간 뒤 해제합니다.

## 기술 스택

| 구분 | 사용 기술 |
|---|---|
| 서버 | Java 17, Spring Boot 4.1.1, Spring JDBC, Thymeleaf |
| 데이터베이스 | H2 2.5.250 (파일 DB, PostgreSQL 모드) |
| 화면 | HTML, CSS, JavaScript |
| EDR 에이전트 | Windows PowerShell 5.1 |
| 방화벽 수집기 | Python 3, iptables |
| 배포 | Ubuntu 24.04, systemd, Nginx |

## 폴더 구조

```text
SYU_UTM/
├─ src/main/java/uys/syu_utm/
│  ├─ config/        로그인·권한 검사, DB 초기화와 마이그레이션
│  ├─ controller/    화면 라우팅과 기능별 API
│  ├─ security/      비밀번호 해시, OTP, QR 코드
│  └─ service/       정책 매칭·정렬, 로그 보관, 자원 수집
├─ src/main/resources/
│  ├─ schema.sql     DB 스키마
│  ├─ static/        CSS, JavaScript
│  └─ templates/     화면 HTML
├─ edr-agent/        Windows EDR 에이전트
│  ├─ 01-install/    연결 확인, 장비 등록, 등록 초기화
│  └─ 02-run/        검사 실행
├─ deploy/cloudv/    서버 배포 스크립트, 방화벽 수집기, Nginx·systemd 설정
└─ docs/             DB·화면·동시성 설계 문서
```

## 로컬 실행

JDK 17이 필요합니다. DB는 따로 설치하지 않아도 됩니다.

```powershell
.\gradlew.bat bootRun
```

macOS와 Linux에서는 `./gradlew bootRun`을 사용합니다.

1. <http://localhost:8080>에 접속합니다.
2. 개발용 계정 `admin` / `Admin1234!`로 로그인합니다.
3. 첫 로그인 때 나오는 QR 코드를 OTP 앱에 등록하고 6자리 번호를 입력합니다.

로컬 환경에는 예시 정책과 로그가 들어 있습니다. DB 파일은 `data/`에 생성되며 Git에 올라가지 않습니다.

> 개발용 계정과 `application.properties`의 기본 토큰은 로컬 전용입니다. 서버에서는 `prod` 프로필과 별도 비밀값을 사용합니다.

## EDR 에이전트 실행

`edr-agent` 폴더의 CMD 파일을 번호 순서대로 실행합니다.

| 파일 | 역할 |
|---|---|
| `01-check.cmd` | 서버 연결 확인 |
| `02-install.cmd` | 장비 등록 요청, 관리자 승인 대기, 1회 시험 |
| `03-test.cmd` | 검사 1회 실행 |
| `04-start.cmd` | 상시 실행 (`Ctrl+C`로 종료) |
| `05-reset.cmd` | 저장된 자격증명 삭제 |

등록 요청은 관리자가 **EDR > 장비 등록 승인**에서 승인해야 완료되며, 15분이 지나면 만료됩니다.

기본 접속 주소는 운영 서버입니다. 로컬 서버로 시험할 때는 `edr-agent` 폴더에서 주소를 직접 지정합니다.

```powershell
powershell -ExecutionPolicy Bypass -File .\01-install\03-setup-edr-agent.ps1 -ServerUrl "http://localhost:8080"
```

배포용 ZIP은 아래 명령으로 만들며 `build/distributions/edr-agent.zip`에 생성됩니다.

```powershell
.\gradlew.bat edrAgentZip
```

## 서버 배포

배포 파일은 [deploy/cloudv](deploy/cloudv)에 있습니다.

| 파일 | 용도 |
|---|---|
| `bootstrap.sh`, `harden-bootstrap.py` | 빈 서버 최초 설치. 비밀값과 관리자 비밀번호를 무작위로 생성 |
| `deploy-frontend.sh` | 기존 서버 업데이트. DB·JAR 백업 후 교체하고 실패하면 이전 JAR로 복구 |
| `firewall-agent.py` | iptables 정책 적용과 패킷 로그 수집 |
| `nginx-syu-utm.conf`, `nginx-acme.conf` | HTTPS 프록시와 인증서 갱신 경로 |
| `syu-utm.service`, `syu-utm-firewall.service` | systemd 서비스 |
| `syu-utm.env.example` | 서버 환경 변수 예시 |

- 다른 서버에 설치할 때는 설정 파일과 에이전트 기본 주소의 IP를 바꿉니다.
- 이미 운영 중인 서버에는 `bootstrap.sh`를 실행하지 않습니다.
- `deploy-frontend.sh`는 방화벽 수집기를 교체하지 않습니다. 수집기가 바뀌면 따로 설치합니다.
- **방화벽 정책은 SSH(22)와 웹(443)에도 그대로 적용됩니다.** 전체 차단 정책을 켜기 전에 관리 PC의 허용 정책을 더 높은 우선순위로 먼저 활성화합니다.

비밀번호, 토큰, SSH 키, 실제 환경 파일, `*.dpapi` 파일은 저장소에 올리지 않습니다.

## 데이터 보관

- 방화벽 패킷과 EDR 차단 기록: 7일
- CPU·메모리·디스크 사용률: 1일
- 로그인·출력 기록: 자동 삭제하지 않음

## 담당

| 이름 | 담당 영역 |
|---|---|
| 서승준 | EDR, OTP, DB·화면 설계, 동시성 제어, 공통 영역 |
| 원태현 | 계정, 로그인, 세션, 권한, 비밀번호 |
| 차성현 | 방화벽, 화면 출력과 출력 로그 |
| 배찬호 | SIEM, 배포 |
| 이주연 | 통합 대시보드, 장비 자원 수집 |

## 문서

- [DB 설계](docs/DB%20설계.md)
- [FE 설계](docs/FE%20설계.md)
- [동시성 제어](docs/동시성%20제어.md)
- [데이터베이스 안내](DATABASE.md)
- [EDR 사용자 매뉴얼](EDR_USER_MANUAL.md)
- [EDR 에이전트 안내](edr-agent/01-install/05-README.md)
