# DB 설계

H2를 사용한다.

## database_seed — 초기 데이터 적용 기록

| 컬럼 | 설명 |
|---|---|
| `version` | 적용한 초기 데이터 버전 |
| `applied_at` | 초기 데이터를 적용한 시각 |

## policy_revision — 정책 편집 버전

| 컬럼 | 설명 |
|---|---|
| `domain` | 정책 구분: FIREWALL 또는 EDR |
| `revision` | 동시 수정 확인에 사용하는 정책 목록 버전 |

## managed_device — 관리 장비

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `name` | 장비 이름 |
| `ip_address` | 장비 IP 주소 |
| `device_type` | 장비 종류: 방화벽, EDR 에이전트, SIEM, 서버 |
| `status` | 장비 상태: ONLINE, OFFLINE, WARNING |
| `last_seen_at` | 마지막 통신 확인 시각 |
| `created_at` | 생성 시각 |

## edr_agent_credential — 에이전트 인증 정보

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `agent_name` | 에이전트 이름 |
| `credential_hash` | 에이전트 인증키의 해시값 |
| `created_at` | 생성 시각 |
| `last_seen_at` | 마지막 통신 확인 시각 |
| `revoked_at` | 사용을 중지한 시각 |

## edr_enrollment_request — 에이전트 등록 요청

| 컬럼 | 설명 |
|---|---|
| `id` | 등록 요청 ID |
| `agent_name` | 에이전트 이름 |
| `endpoint_ip` | 검사 대상 PC의 IP 주소 |
| `request_secret_hash` | 요청자 확인용 비밀값의 해시 |
| `status` | 요청 상태: 대기, 승인, 거부, 폐기, 만료 |
| `expires_at` | 유효기간이 끝나는 시각 |
| `approved_at` | 승인 시각 |
| `rejected_at` | 거부 시각 |
| `credential_delivered_at` | 인증키를 에이전트에 전달한 시각 |
| `created_at` | 생성 시각 |

## resource_metric — 장비 자원 사용량

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `device_id` | 연결된 장비 ID |
| `collected_at` | 데이터 수집 시각 |
| `cpu_percent` | CPU 사용률(%) |
| `memory_percent` | 메모리 사용률(%) |
| `disk_percent` | 디스크 사용률(%) |
| `network_in_bytes` | 수신 데이터량(바이트) |
| `network_out_bytes` | 송신 데이터량(바이트) |

## administrator_account — 관리자 계정

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `username` | 로그인 아이디 |
| `password_hash` | 비밀번호 해시값 |
| `otp_secret` | OTP 생성에 사용하는 비밀키 |
| `otp_enrolled` | OTP 등록 완료 여부 |
| `max_concurrent_sessions` | 허용하는 동시접속 수 |
| `unlimited_session` | 세션 시간 제한을 없앨지 여부 |
| `password_changed_at` | 비밀번호 변경 시각 |
| `password_expires_at` | 비밀번호 만료 시각 |
| `active` | 사용 또는 적용 여부 |
| `version` | 동시 수정 확인에 사용하는 계정 버전 |
| `created_at` | 생성 시각 |
| `updated_at` | 마지막 수정 시각 |

## application_page — 권한 대상 화면

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `page_code` | 화면 식별 코드 |
| `page_name` | 화면 이름 |
| `module_name` | 화면이 속한 기능 구분 |
| `route_path` | 화면 접속 경로 |

## account_page_permission — 계정별 화면 권한

| 컬럼 | 설명 |
|---|---|
| `account_id` | 연결된 관리자 계정 ID |
| `page_id` | 권한을 부여할 화면 ID |
| `can_view` | 화면 조회 허용 여부 |
| `can_manage` | 화면 관리 허용 여부 |
| `granted_at` | 권한 부여 시각 |

## administrator_session — 관리자 접속 세션

| 컬럼 | 설명 |
|---|---|
| `id` | 접속 세션 ID |
| `account_id` | 연결된 관리자 계정 ID |
| `session_token_hash` | 세션 토큰의 해시값 |
| `client_ip` | 접속한 IP 주소 |
| `created_at` | 생성 시각 |
| `last_accessed_at` | 마지막 접속 갱신 시각 |
| `expires_at` | 유효기간이 끝나는 시각 |
| `revoked_at` | 사용을 중지한 시각 |

## login_history — 로그인 기록

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `account_id` | 연결된 관리자 계정 ID |
| `attempted_username` | 로그인할 때 입력한 아이디 |
| `client_ip` | 접속한 IP 주소 |
| `success` | 로그인 성공 여부 |
| `failure_reason` | 로그인 실패 사유 |
| `accessed_at` | 로그인을 시도한 시각 |

## print_log — 출력 기록

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `account_id` | 연결된 관리자 계정 ID |
| `username` | 출력 당시 사용자 아이디 |
| `client_ip` | 접속한 IP 주소 |
| `page_path` | 출력한 화면 경로 |
| `printed_at` | 출력 시각 |

## firewall_policy — 방화벽 정책

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `policy_code` | 정책 식별 코드 |
| `policy_name` | 정책 이름 |
| `list_type` | 차단 또는 허용 |
| `priority` | 정책 적용 우선순위 |
| `source_ip` | 정책 대상 출발지 IP 조건 |
| `source_port_values` | 출발지 포트 조건 |
| `destination_ip` | 정책 대상 목적지 IP 조건 |
| `destination_port_values` | 목적지 포트 조건 |
| `managed_by` | 정책 관리 주체: 수동(MANUAL) 또는 EDR |
| `edr_policy_id` | 연동된 EDR 정책 ID |
| `protocol` | 대상 통신 방식: ANY, TCP, UDP, ICMP |
| `active` | 사용 또는 적용 여부 |
| `created_by` | 정책을 등록한 계정 ID |
| `updated_by` | 정책을 마지막으로 수정한 계정 ID |
| `created_at` | 생성 시각 |
| `updated_at` | 마지막 수정 시각 |

## firewall_packet — 방화벽 패킷 기록

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `collected_at` | 데이터 수집 시각 |
| `device_id` | 연결된 장비 ID |
| `protocol` | 패킷 통신 방식: TCP, UDP, ICMP, OTHER |
| `source_ip` | 패킷 출발지 IP |
| `source_port` | 패킷 출발지 포트 |
| `destination_ip` | 패킷 목적지 IP |
| `destination_port` | 패킷 목적지 포트 |
| `action` | 처리 결과: 허용(ACCEPT), 차단(DROP), 거부(REJECT) |
| `related_policy_code` | 기록 당시 관련 정책 코드 |
| `related_policy_name` | 기록 당시 관련 정책 이름 |
| `tcp_flags` | TCP 상태 플래그(SYN, ACK 등) |
| `raw_log` | 수집한 원본 로그 |

## edr_firewall_block — 장비별 EDR 방화벽 차단

| 컬럼 | 설명 |
|---|---|
| `firewall_policy_id` | 차단에 사용하는 방화벽 정책 ID |
| `agent_name` | 에이전트 이름 |
| `source_ip` | 차단 대상 IP |
| `recovery_started_at` | 복구 대기를 시작한 시각 |

## edr_policy — EDR 검사 정책

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `policy_code` | 정책 식별 코드 |
| `policy_name` | 정책 이름 |
| `policy_type` | 검사 종류: 레지스트리, 파일, 프로세스, 시작 항목, 방화벽, 공유, 클립보드 |
| `registry_path` | 검사할 레지스트리 경로 |
| `registry_value_name` | 검사할 레지스트리 값 이름 |
| `file_path` | 검사할 파일 경로 |
| `inspection_value` | 검사 결과와 비교할 기준값 |
| `comparison_mode` | 비교 방식: 일치 또는 포함 |
| `file_exists_only` | 파일 내용 대신 존재 여부만 검사할지 여부 |
| `process_name` | 검사할 프로세스 이름 |
| `process_path` | 검사할 프로세스 실행 파일 경로 |
| `process_sha256` | 검사할 실행 파일의 SHA-256 해시 |
| `response_action` | 탐지 후 동작: 보고 또는 종료 |
| `active` | 사용 또는 적용 여부 |
| `created_by` | 정책을 등록한 계정 ID |
| `updated_by` | 정책을 마지막으로 수정한 계정 ID |
| `created_at` | 생성 시각 |
| `updated_at` | 마지막 수정 시각 |

## edr_block_session — EDR 탐지 기록

| 컬럼 | 설명 |
|---|---|
| `id` | 각 기록을 구분하는 고유 ID |
| `collected_at` | 데이터 수집 시각 |
| `device_id` | 연결된 장비 ID |
| `endpoint_ip` | 검사 대상 PC의 IP 주소 |
| `related_policy_code` | 기록 당시 관련 정책 코드 |
| `related_policy_name` | 기록 당시 관련 정책 이름 |
| `detail` | 탐지 상황의 상세 내용 |

## SIEM - 조회 테이블
없으며 구현시 api를 조합하여 구현