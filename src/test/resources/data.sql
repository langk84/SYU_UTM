MERGE INTO managed_device (id, name, ip_address, device_type, status, last_seen_at) KEY(id) VALUES
    (1, 'UTM-FW-01', '10.0.0.1', 'FIREWALL', 'ONLINE', CURRENT_TIMESTAMP),
    (2, 'EDR-AGENT-01', '192.168.0.31', 'EDR_AGENT', 'ONLINE', CURRENT_TIMESTAMP),
    (3, 'EDR-AGENT-02', '192.168.0.44', 'EDR_AGENT', 'ONLINE', CURRENT_TIMESTAMP);

MERGE INTO administrator_account (id, username, password_hash, max_concurrent_sessions, password_changed_at, password_expires_at, active) KEY(id) VALUES
    (1, 'admin', 'UNINITIALIZED', 3, CURRENT_TIMESTAMP, DATEADD('DAY', 90, CURRENT_TIMESTAMP), TRUE),
    (2, 'security01', 'UNINITIALIZED', 1, CURRENT_TIMESTAMP, DATEADD('DAY', 30, CURRENT_TIMESTAMP), TRUE);

MERGE INTO policy_revision (domain, revision) KEY(domain) VALUES
    ('EDR', 0), ('FIREWALL', 0);

MERGE INTO application_page (id, page_code, page_name, module_name, route_path) KEY(id) VALUES
    (1, 'DASHBOARD', '통합대시보드', 'DASHBOARD', '/dashboard'),
    (2, 'FW_PACKETS', '방화벽-모든 패킷 보기', 'FIREWALL', '/firewall/packets'),
    (3, 'FW_POLICY_REGISTER', '방화벽-차단 정책 등록', 'FIREWALL', '/firewall/policies/register'),
    (4, 'FW_POLICY_APPLY', '방화벽-차단 정책 적용', 'FIREWALL', '/firewall/policies/apply'),
    (5, 'FW_POLICY_VALIDATION', '방화벽-차단 정책 유효 확인', 'FIREWALL', '/firewall/policies/validation'),
    (6, 'FW_POLICY_REPORT', '방화벽-차단 정책 정상 구동 보고', 'FIREWALL', '/firewall/policies/report'),
    (7, 'EDR_POLICY_REGISTER', 'EDR-차단 정책 등록', 'EDR', '/edr/policies/register'),
    (8, 'EDR_POLICY_APPLY', 'EDR-차단 정책 적용', 'EDR', '/edr/policies/apply'),
    (9, 'EDR_SESSIONS', 'EDR-최근 차단 세션', 'EDR', '/edr/sessions'),
    (14, 'EDR_ENROLLMENT', 'EDR-장비 등록 승인', 'EDR', '/edr/enrollment'),
    (10, 'SIEM', 'SIEM', 'SIEM', '/siem'),
    (12, 'ACCOUNTS', '계정 관리', 'ACCOUNT', '/accounts'),
    (13, 'PRINT_LOGS', '출력 로그', 'ACCOUNT', '/accounts/print-logs');

MERGE INTO account_page_permission (account_id, page_id, can_view, can_manage) KEY(account_id, page_id)
SELECT 1, id, TRUE, TRUE FROM application_page;

MERGE INTO account_page_permission (account_id, page_id, can_view, can_manage) KEY(account_id, page_id) VALUES
    (2, 1, TRUE, FALSE), (2, 2, TRUE, FALSE), (2, 9, TRUE, FALSE), (2, 10, TRUE, FALSE);

MERGE INTO firewall_policy (id, policy_code, policy_name, list_type, priority, source_ip, destination_ip, destination_port_values, protocol, active, created_by, updated_by) KEY(id) VALUES
    (1, 'FW-001', '악성 IP 차단', 'BLACKLIST', 1, '185.220.101.42', NULL, NULL, 'ANY', TRUE, 1, 1),
    (2, 'FW-002', '관리망 SSH 허용', 'WHITELIST', 2, '172.16.10.24', '10.0.0.21', '22', 'TCP', TRUE, 1, 1),
    (3, 'FW-003', '내부 특정 IP 차단', 'BLACKLIST', 3, '192.168.0.1', NULL, NULL, 'ANY', FALSE, 1, 1),
    (4, 'FW-004', '신규 웹 서비스 허용', 'WHITELIST', 4, NULL, '10.0.0.99', '443', 'TCP', FALSE, 1, 1),
    (5, 'FW-005', '내부 특정 IP 예외', 'WHITELIST', 5, '192.168.0.1', NULL, NULL, 'ANY', FALSE, 1, 1);

MERGE INTO firewall_packet (id, collected_at, device_id, protocol, source_ip, source_port, destination_ip, destination_port, action, related_policy_code, related_policy_name) KEY(id) VALUES
    (1, DATEADD('MINUTE', -2, CURRENT_TIMESTAMP), 1, 'TCP', '192.168.0.1', 51244, '10.0.0.10', 443, 'DROP', 'FW-003', '내부 특정 IP 차단'),
    (2, DATEADD('MINUTE', -8, CURRENT_TIMESTAMP), 1, 'TCP', '172.16.10.24', 60132, '10.0.0.21', 22, 'ACCEPT', 'FW-002', '관리망 SSH 허용'),
    (3, DATEADD('MINUTE', -25, CURRENT_TIMESTAMP), 1, 'UDP', '192.168.0.55', 5353, '224.0.0.251', 5353, 'ACCEPT', NULL, NULL),
    (4, DATEADD('HOUR', -3, CURRENT_TIMESTAMP), 1, 'TCP', '185.220.101.42', 42116, '10.0.0.10', 443, 'DROP', 'FW-001', '악성 IP 차단'),
    (5, DATEADD('HOUR', -20, CURRENT_TIMESTAMP), 1, 'TCP', '192.168.0.1', 49820, '10.0.0.20', 8080, 'DROP', 'FW-003', '내부 특정 IP 차단'),
    (6, DATEADD('MINUTE', -1, CURRENT_TIMESTAMP), 1, 'TCP', '10.0.0.45', 40210, '10.0.0.45', 80, 'DROP', NULL, NULL);

MERGE INTO edr_policy (id, policy_code, policy_name, policy_type, registry_path, registry_value_name, file_path, inspection_value, file_exists_only, active, created_by, updated_by) KEY(id) VALUES
    (1, 'EDR-001', 'Run 키 악성 등록 검사', 'REGISTRY', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', 'Updater', NULL, 'malware.exe', FALSE, TRUE, 1, 1),
    (2, 'EDR-002', '의심 PowerShell 스크립트', 'FILE', NULL, NULL, 'C:\\Temp\\update.ps1', 'SHA256:8f3a...', FALSE, TRUE, 1, 1),
    (3, 'EDR-003', '랜섬웨어 노트 파일', 'FILE', NULL, NULL, 'C:\\Users\\Public\\README_LOCKED.txt', NULL, TRUE, FALSE, 1, 1);

MERGE INTO edr_block_session (id, collected_at, device_id, endpoint_ip, related_policy_code, related_policy_name, detail) KEY(id) VALUES
    (1, DATEADD('MINUTE', -12, CURRENT_TIMESTAMP), 2, '192.168.0.31', 'EDR-002', '의심 PowerShell 스크립트', '의심 PowerShell 스크립트 차단'),
    (2, DATEADD('MINUTE', -45, CURRENT_TIMESTAMP), 3, '192.168.0.44', 'EDR-001', 'Run 키 악성 등록 검사', 'Run 키 악성 등록 탐지');

MERGE INTO login_history (id, account_id, attempted_username, client_ip, success, failure_reason, accessed_at) KEY(id) VALUES
    (1, 1, 'admin', '192.168.0.10', TRUE, NULL, DATEADD('MINUTE', -7, CURRENT_TIMESTAMP)),
    (2, 2, 'security01', '192.168.0.24', TRUE, NULL, DATEADD('MINUTE', -42, CURRENT_TIMESTAMP)),
    (3, NULL, 'unknown', '203.0.113.18', FALSE, 'INVALID_CREDENTIALS', DATEADD('MINUTE', -95, CURRENT_TIMESTAMP));

MERGE INTO resource_metric (id, device_id, collected_at, cpu_percent, memory_percent, disk_percent, network_in_bytes, network_out_bytes) KEY(id) VALUES
    (1, 1, CURRENT_TIMESTAMP, 42, 68, 54, 3100000, 2200000);

ALTER TABLE firewall_policy ALTER COLUMN id RESTART WITH 1000;
ALTER TABLE firewall_packet ALTER COLUMN id RESTART WITH 1000;
ALTER TABLE edr_policy ALTER COLUMN id RESTART WITH 1000;
ALTER TABLE edr_block_session ALTER COLUMN id RESTART WITH 1000;
ALTER TABLE administrator_account ALTER COLUMN id RESTART WITH 1000;
ALTER TABLE login_history ALTER COLUMN id RESTART WITH 1000;
ALTER TABLE managed_device ALTER COLUMN id RESTART WITH 1000;
ALTER TABLE resource_metric ALTER COLUMN id RESTART WITH 1000;
