# SYU_UTM 데이터베이스

개발 환경은 별도 설치 없이 실행되는 H2 파일 DB를 사용한다. 애플리케이션을 실행하면 `data/syu-utm.mv.db`가 생성되고 `schema.sql`, `data.sql`이 자동 적용된다.

## 주요 영역

- 계정: `administrator_account`, `application_page`, `account_page_permission`, `administrator_session`, `login_history`
- 방화벽: `firewall_policy`, `firewall_packet`
- EDR: `edr_policy`, `edr_block_session`, `edr_enrollment_request`, `edr_agent_credential`
- SIEM: `firewall_packet`, `edr_block_session`을 통합 조회하여 탐지를 계산한다. 별도 저장 테이블은 없다.
- 장비/대시보드: `managed_device`, `resource_metric`

정책 등록 화면은 `policy_revision`의 도메인별 revision으로 동시 편집을 검사한다. 일괄 저장 시 revision 행을 잠그고 요청값과 비교한다.

방화벽 정책 등록·적용·유효성 확인·정상 구동 보고는 모두 `firewall_policy` 한 테이블을 기준으로 동작한다. 유효성은 정책 간 조건을 비교하고, 정상 구동 여부는 `firewall_packet`과 실시간으로 대조해 계산하므로 별도의 정책 상태 테이블을 두지 않는다.

초기 데이터는 `database_seed` 버전으로 관리되며 최초 한 번만 입력된다. 이후 서버를 재시작해도 사용자가 추가하거나 수정한 정책을 초기 데이터가 덮어쓰지 않는다.

방화벽 패킷과 EDR 차단 세션은 정책 코드·이름을 수집 시점의 텍스트 스냅샷으로 저장한다. 로그는 정책 테이블을 외래키로 참조하지 않으므로 정책을 삭제해도 과거 로그와 화면의 정책 문맥이 유지된다.

비밀번호 원문과 세션 토큰 원문은 저장하지 않는다. 비밀번호는 PBKDF2-HMAC-SHA256으로 해시하고 세션 ID는 SHA-256 해시로 저장한다. OTP는 RFC 6238 방식의 30초 TOTP를 사용하며 서버에는 계정별 Base32 등록 키를 저장한다. 운영 환경에서는 OTP 키도 별도 암호화 키로 암호화하여 보관해야 한다.

## H2 콘솔에서 직접 수정하기

개발 서버 실행 중 브라우저에서 `http://localhost:8080/h2-console`을 연다.

- JDBC URL: `jdbc:h2:file:./data/syu-utm;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH`
- 사용자명: `sa`
- 비밀번호: 비워 둠

콘솔에서 `SELECT`, `UPDATE`, `DELETE` SQL을 실행해 데이터를 직접 확인하거나 수정할 수 있다. 서버가 실행 중인 상태에서 콘솔을 사용하는 것이 안전하며, 계정·세션·정책 테이블의 외래키 관계를 확인한 뒤 수정한다. 운영 환경에서는 `spring.h2.console.enabled=false`로 반드시 끈다.

초기 개발 계정은 `admin / Admin1234!`이다. OTP 등록 키는 계정별로 최초 로그인 시 생성되며, 재기동해도 DB에 저장된 키를 유지한다.

스키마는 신규 DB 기준이다. 이전 개발 DB의 구조·데이터를 변환하는 마이그레이션은 제공하지 않는다. 테스트 데이터를 보존해야 하면 별도 백업 후 새 DB 경로로 실행한다.

## EDR 에이전트 통신

`edr-agent/01-install/02-configure-edr-enrollment.ps1`은 사용자 입력 없이 등록 요청 secret을 만들고 관리자 승인 상태를 polling한다. 승인된 credential은 현재 Windows 사용자 DPAPI로만 저장된다. `edr_enrollment_request`에는 secret 해시만 저장하며, 만료·중복·거부 요청은 credential을 발급하지 않는다. 관리자는 `/edr/enrollment`에서 요청을 승인·거부하고 발급 credential을 폐기할 수 있다.

`edr-agent/02-run/01-edr-agent.ps1`은 활성 정책을 검사하고 `X-EDR-Agent-Credential`로 인증한다.

- `GET /api/edr/agent/policies`: 활성 정책 조회
- `POST /api/edr/agent/heartbeat`: 에이전트 이름·endpoint IP와 온라인 상태 전송
- `POST /api/edr/agent/states`: 탐지·복구 상태를 반영하고 탐지 로그를 저장
- `POST /api/edr/agent/enrollment-requests`: 공개 등록 요청 생성
- `POST /api/edr/agent/enrollment-requests/status`: 승인 상태 polling 및 credential 1회 전달

설치와 실행은 [EDR 에이전트 안내](edr-agent/01-install/05-README.md)를 따른다.
