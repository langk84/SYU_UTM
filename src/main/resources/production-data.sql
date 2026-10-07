-- Production starts without demo policies, packets, findings, or SIEM events.
-- DatabaseSeeder replaces the sentinel hashes and generates fresh OTP secrets.
MERGE INTO administrator_account
    (id, username, password_hash, max_concurrent_sessions, password_changed_at,
     password_expires_at, active)
KEY(id) VALUES
    (1, 'admin', 'UNINITIALIZED', 3, CURRENT_TIMESTAMP,
     DATEADD('DAY', 90, CURRENT_TIMESTAMP), TRUE),
    (2, 'security01', 'UNINITIALIZED', 1, CURRENT_TIMESTAMP,
     DATEADD('DAY', 30, CURRENT_TIMESTAMP), TRUE);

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

MERGE INTO account_page_permission (account_id, page_id, can_view, can_manage)
KEY(account_id, page_id)
SELECT 1, id, TRUE, TRUE FROM application_page;

MERGE INTO account_page_permission
    (account_id, page_id, can_view, can_manage)
KEY(account_id, page_id) VALUES
    (2, 1, TRUE, FALSE), (2, 2, TRUE, FALSE), (2, 9, TRUE, FALSE),
    (2, 10, TRUE, FALSE);

ALTER TABLE administrator_account ALTER COLUMN id RESTART WITH 1000;
ALTER TABLE managed_device ALTER COLUMN id RESTART WITH 1000;
