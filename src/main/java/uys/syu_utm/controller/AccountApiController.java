package uys.syu_utm.controller;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpSession;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import uys.syu_utm.security.PasswordService;
import uys.syu_utm.security.TotpService;

@RestController
@RequestMapping("/api/accounts")
public class AccountApiController {

    private final JdbcTemplate jdbcTemplate;
    private final PasswordService passwordService;
    private final TotpService totpService;

    public AccountApiController(JdbcTemplate jdbcTemplate, PasswordService passwordService, TotpService totpService) {
        this.jdbcTemplate = jdbcTemplate;
        this.passwordService = passwordService;
        this.totpService = totpService;
    }

    @GetMapping
    public List<Map<String, Object>> accounts() {
        jdbcTemplate.update("DELETE FROM administrator_session WHERE expires_at <= CURRENT_TIMESTAMP OR revoked_at IS NOT NULL");
        return jdbcTemplate.query("""
                SELECT a.id, a.username, a.max_concurrent_sessions, a.unlimited_session, a.password_expires_at, a.active, a.version
                FROM administrator_account a ORDER BY a.id
                """, this::mapAccount);
    }

    @PostMapping
    @Transactional
    public Map<String, Object> create(@RequestBody AccountRequest request) {
        Integer duplicate = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM administrator_account WHERE LOWER(username) = LOWER(?)", Integer.class, request.username());
        if (duplicate != null && duplicate > 0) throw new ResponseStatusException(HttpStatus.CONFLICT, "이미 사용 중인 아이디입니다.");
        if (jdbcTemplate.queryForList("SELECT page_name FROM application_page ORDER BY id", String.class) == null || jdbcTemplate.queryForList("SELECT page_name FROM application_page ORDER BY id", String.class).isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "페이지 권한을 하나 이상 선택하세요.");
        }

        OffsetDateTime now = OffsetDateTime.now();
        String otpSecret = totpService.newSecret();
        jdbcTemplate.update("""
                INSERT INTO administrator_account
                    (username, password_hash, max_concurrent_sessions, unlimited_session, password_changed_at,
                     password_expires_at, otp_secret, otp_enrolled, active, version)
                VALUES (?, ?, ?, ?, ?, ?, ?, FALSE, TRUE, 0)
                """, request.username().trim(), passwordService.hash(request.password()), 1,
                request.unlimitedSession(), now, now.plusDays(36500), otpSecret);
        Long accountId = jdbcTemplate.queryForObject(
                "SELECT id FROM administrator_account WHERE username = ?", Long.class, request.username().trim());
        for (String permission : jdbcTemplate.queryForList("SELECT page_name FROM application_page ORDER BY id", String.class)) {
            int inserted = jdbcTemplate.update("""
                    INSERT INTO account_page_permission(account_id, page_id, can_view, can_manage)
                    SELECT ?, id, TRUE, FALSE FROM application_page WHERE page_name = ?
                    """, accountId, permission);
            if (inserted == 0) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "존재하지 않는 페이지 권한입니다: " + permission);
        }
        Map<String, Object> account = findAccount(accountId);
        account.put("otpSetupKey", otpSecret);
        return account;
    }

    @PutMapping("/{username}")
    @Transactional
    public Map<String, Object> update(@PathVariable String username, @RequestBody AccountUpdateRequest request, HttpSession session) {
        validatePermissions(jdbcTemplate.queryForList("SELECT page_name FROM application_page ORDER BY id", String.class));
        AccountIdentity account = findIdentity(username);
        OffsetDateTime now = OffsetDateTime.now();
        int changed;
        if (request.password() != null && !request.password().isBlank()) {
            changed = jdbcTemplate.update("""
                    UPDATE administrator_account SET password_hash = ?, max_concurrent_sessions = ?, unlimited_session = ?,
                        password_changed_at = ?, password_expires_at = ?, version = version + 1,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ? AND version = ?
                    """, passwordService.hash(request.password()), 1, request.unlimitedSession(), now,
                    now.plusDays(36500), account.id(), request.version());
        } else {
            changed = jdbcTemplate.update("""
                    UPDATE administrator_account SET max_concurrent_sessions = ?, unlimited_session = ?, password_expires_at = ?,
                        version = version + 1, updated_at = CURRENT_TIMESTAMP
                    WHERE id = ? AND version = ?
                    """, 1, request.unlimitedSession(), now.plusDays(36500), account.id(), request.version());
        }
        if (changed == 0) throw new ResponseStatusException(HttpStatus.CONFLICT, "계정 정보가 다른 화면에서 변경되었습니다.");
        jdbcTemplate.update("DELETE FROM account_page_permission WHERE account_id = ?", account.id());
        savePermissions(account.id(), jdbcTemplate.queryForList("SELECT page_name FROM application_page ORDER BY id", String.class));
        if (account.id().equals(session.getAttribute(AuthApiController.ACCOUNT_ID))) {
            session.setMaxInactiveInterval(request.unlimitedSession() ? -1 : 600);
            if (request.unlimitedSession()) {
                jdbcTemplate.update("""
                        UPDATE administrator_session SET expires_at = DATEADD('YEAR', 100, CURRENT_TIMESTAMP),
                            last_accessed_at = CURRENT_TIMESTAMP
                        WHERE id = ? AND revoked_at IS NULL
                        """, session.getAttribute("databaseSessionId"));
            } else {
                jdbcTemplate.update("""
                        UPDATE administrator_session SET expires_at = DATEADD('SECOND', 600, CURRENT_TIMESTAMP),
                            last_accessed_at = CURRENT_TIMESTAMP
                        WHERE id = ? AND revoked_at IS NULL
                        """, session.getAttribute("databaseSessionId"));
            }
        }
        return findAccount(account.id());
    }

    @PatchMapping("/{username}/state")
    @Transactional
    public Map<String, Object> changeState(@PathVariable String username, @RequestBody AccountStateRequest request, HttpSession session) {
        AccountIdentity account = findIdentity(username);
        preventSelfAction(account.id(), request.active(), session);
        int changed = jdbcTemplate.update("""
                UPDATE administrator_account SET active = ?, version = version + 1,
                    updated_at = CURRENT_TIMESTAMP WHERE id = ? AND version = ?
                """, request.active(), account.id(), request.version());
        if (changed == 0) throw new ResponseStatusException(HttpStatus.CONFLICT, "계정 정보가 다른 화면에서 변경되었습니다.");
        if (!request.active()) {
            jdbcTemplate.update("UPDATE administrator_session SET revoked_at = CURRENT_TIMESTAMP WHERE account_id = ? AND revoked_at IS NULL", account.id());
        }
        return findAccount(account.id());
    }

    @DeleteMapping("/{username}")
    @Transactional
    public synchronized void delete(@PathVariable String username, HttpSession session) {
        AccountIdentity account = findIdentity(username);
        if (account.id().equals(session.getAttribute(AuthApiController.ACCOUNT_ID))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "현재 로그인한 계정은 삭제할 수 없습니다.");
        }
        try {
            // 정책 이력은 보존하되, 삭제 계정에 대한 작성자·수정자 참조만 해제합니다.
            jdbcTemplate.update("UPDATE firewall_policy SET created_by = NULL WHERE created_by = ?", account.id());
            jdbcTemplate.update("UPDATE firewall_policy SET updated_by = NULL WHERE updated_by = ?", account.id());
            jdbcTemplate.update("UPDATE edr_policy SET created_by = NULL WHERE created_by = ?", account.id());
            jdbcTemplate.update("UPDATE edr_policy SET updated_by = NULL WHERE updated_by = ?", account.id());
            jdbcTemplate.update("DELETE FROM administrator_account WHERE id = ?", account.id());
        } catch (DataIntegrityViolationException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "연결된 기록 때문에 계정을 삭제할 수 없습니다. 계정 비활성화를 사용하세요.");
        }
    }

    @GetMapping("/access-history")
    public Map<String, Object> accessHistory(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "50") int size) {
        validatePaging(page, size);
        long offset = (long) (page - 1) * size;
        Integer total = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM login_history", Integer.class);
        List<Map<String, Object>> items = jdbcTemplate.query("""
                SELECT attempted_username, client_ip, success, accessed_at
                FROM login_history ORDER BY accessed_at DESC, id DESC LIMIT ? OFFSET ?
                """, (rs, rowNum) -> Map.of(
                "username", rs.getString("attempted_username"),
                "ip", rs.getString("client_ip"),
                "success", rs.getBoolean("success"),
                "accessedAt", rs.getObject("accessed_at").toString()), size, offset);
        return Map.of("items", items, "total", total == null ? 0 : total, "page", page, "size", size);
    }

    private void validatePaging(int page, int size) {
        if (page < 1 || size != 50) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "페이지 크기는 50으로 고정됩니다.");
    }

    private Map<String, Object> findAccount(Long id) {
        return jdbcTemplate.query("""
                SELECT a.id, a.username, a.max_concurrent_sessions, a.unlimited_session, a.password_expires_at, a.active, a.version
                FROM administrator_account a WHERE a.id = ?
                """, this::mapAccount, id).stream().findFirst().orElseThrow();
    }

    private Map<String, Object> mapAccount(ResultSet rs, int rowNum) throws SQLException {
        long accountId = rs.getLong("id");
        OffsetDateTime expiresAt = rs.getObject("password_expires_at", OffsetDateTime.class);
        List<String> permissions = jdbcTemplate.queryForList("""
                SELECT p.page_name FROM account_page_permission ap
                JOIN application_page p ON p.id = ap.page_id
                WHERE ap.account_id = ? ORDER BY p.id
                """, String.class, accountId);
        List<String> sessionIps = jdbcTemplate.queryForList("""
                SELECT client_ip FROM administrator_session
                WHERE account_id = ? AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
                ORDER BY last_accessed_at DESC
                """, String.class, accountId);
        Map<String, Object> account = new LinkedHashMap<>();
        account.put("username", rs.getString("username"));
        account.put("sessionLimit", rs.getInt("max_concurrent_sessions"));
        account.put("unlimitedSession", rs.getBoolean("unlimited_session"));
        account.put("passwordExpiresAt", expiresAt.toString());
        account.put("remainingDays", Math.max(0, ChronoUnit.DAYS.between(OffsetDateTime.now(), expiresAt) + 1));
        account.put("permissions", permissions);
        account.put("active", rs.getBoolean("active"));
        account.put("version", rs.getLong("version"));
        account.put("activeSessionCount", sessionIps.size());
        account.put("activeSessionIps", sessionIps);
        return account;
    }

    private AccountIdentity findIdentity(String username) {
        return jdbcTemplate.query("SELECT id, username FROM administrator_account WHERE username = ?",
                (rs, rowNum) -> new AccountIdentity(rs.getLong("id"), rs.getString("username")), username)
                .stream().findFirst().orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "계정을 찾을 수 없습니다."));
    }

    private void validatePermissions(List<String> permissions) {
        if (permissions == null || permissions.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "페이지 권한을 하나 이상 선택하세요.");
        }
    }

    private void savePermissions(Long accountId, List<String> permissions) {
        for (String permission : permissions) {
            int inserted = jdbcTemplate.update("""
                    INSERT INTO account_page_permission(account_id, page_id, can_view, can_manage)
                    SELECT ?, id, TRUE, FALSE FROM application_page WHERE page_name = ?
                    """, accountId, permission);
            if (inserted == 0) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "존재하지 않는 페이지 권한입니다: " + permission);
        }
    }

    private void preventSelfAction(Long accountId, boolean active, HttpSession session) {
        if (!active && accountId.equals(session.getAttribute(AuthApiController.ACCOUNT_ID))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "현재 로그인한 계정은 비활성화할 수 없습니다.");
        }
    }

    public record AccountRequest(String username, String password, int sessionLimit,
                                 boolean unlimitedSession, int passwordDays, List<String> permissions) {}
    public record AccountUpdateRequest(String password, int sessionLimit, int passwordDays,
                                       boolean unlimitedSession, List<String> permissions, long version) {}
    public record AccountStateRequest(boolean active, long version) {}
    private record AccountIdentity(Long id, String username) {}
}
