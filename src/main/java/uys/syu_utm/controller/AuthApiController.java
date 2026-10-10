package uys.syu_utm.controller;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.net.URLEncoder;
import java.time.OffsetDateTime;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import uys.syu_utm.security.PasswordService;
import uys.syu_utm.security.OtpQrService;
import uys.syu_utm.security.TotpService;

@RestController
@RequestMapping("/api/auth")
public class AuthApiController {

    public static final String ACCOUNT_ID = "authenticatedAccountId";
    public static final String USERNAME = "authenticatedUsername";
    private static final String DB_SESSION_ID = "databaseSessionId";
    private static final int SESSION_SECONDS = 600;

    private final JdbcTemplate jdbcTemplate;
    private final PasswordService passwordService;
    private final TotpService totpService;
    private final OtpQrService otpQrService;

    public AuthApiController(JdbcTemplate jdbcTemplate, PasswordService passwordService, TotpService totpService,
                             OtpQrService otpQrService) {
        this.jdbcTemplate = jdbcTemplate;
        this.passwordService = passwordService;
        this.totpService = totpService;
        this.otpQrService = otpQrService;
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody LoginRequest login, HttpServletRequest request) {
        AccountAuth account = jdbcTemplate.query("""
                SELECT id, username, password_hash, otp_secret, otp_enrolled, max_concurrent_sessions,
                       unlimited_session,
                       password_expires_at, active
                FROM administrator_account WHERE LOWER(username) = LOWER(?)
                """, (rs, rowNum) -> new AccountAuth(rs.getLong("id"), rs.getString("username"),
                rs.getString("password_hash"), rs.getString("otp_secret"), rs.getInt("max_concurrent_sessions"),
                rs.getBoolean("unlimited_session"),
                rs.getObject("password_expires_at", OffsetDateTime.class), rs.getBoolean("active"),
                rs.getBoolean("otp_enrolled")), login.username()).stream().findFirst().orElse(null);

        String clientIp = clientIp(request);
        if (account == null || !account.active() || !passwordService.matches(login.password(), account.passwordHash())) {

            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "아이디 또는 비밀번호가 올바르지 않습니다.");
        }
        if (!account.otpEnrolled() && !totpService.verify(account.otpSecret(), login.otp())) {
            String setupUri = otpSetupUri(account.username(), account.otpSecret());
            return Map.of(
                    "otpSetupRequired", true,
                    "otpSetupKey", account.otpSecret(),
                    "otpSetupUri", setupUri,
                    "otpQrCode", otpQrService.dataUri(setupUri));
        }
        if (!totpService.verify(account.otpSecret(), login.otp())) {

            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "OTP가 올바르지 않습니다.");
        }
        if (!account.otpEnrolled()) {
            jdbcTemplate.update("UPDATE administrator_account SET otp_enrolled = TRUE, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    account.id());
        }

        HttpSession session = request.getSession(true);
        session.setMaxInactiveInterval(account.unlimitedSession() ? -1 : SESSION_SECONDS);
        session.setAttribute(ACCOUNT_ID, account.id());
        session.setAttribute(USERNAME, account.username());
        return Map.of("username", account.username(), "expiresInSeconds",
                account.unlimitedSession() ? -1 : SESSION_SECONDS,
                "unlimitedSession", account.unlimitedSession(), "redirect", "/dashboard");
    }

    @GetMapping("/me")
    public Map<String, Object> me(HttpSession session) {
        requireLogin(session);
        Long accountId = (Long) session.getAttribute(ACCOUNT_ID);
        Boolean unlimited = jdbcTemplate.queryForObject("SELECT unlimited_session FROM administrator_account WHERE id = ?", Boolean.class, accountId);
        return Map.of("username", session.getAttribute(USERNAME), "expiresInSeconds", session.getMaxInactiveInterval(),
                "unlimitedSession", Boolean.TRUE.equals(unlimited));
    }

    @PostMapping("/logout")
    public void logout(HttpSession session) {
        session.invalidate();
    }

    private void requireLogin(HttpSession session) {
        if (session.getAttribute(ACCOUNT_ID) == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    }

    private String clientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        String ip = forwarded == null || forwarded.isBlank() ? request.getRemoteAddr() : forwarded.split(",")[0].trim();
        return "0:0:0:0:0:0:0:1".equals(ip) || "::1".equals(ip) ? "127.0.0.1" : ip;
    }

    private String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException(exception);
        }
    }

    private String otpSetupUri(String username, String secret) {
        String label = URLEncoder.encode("SYU_UTM:" + username, StandardCharsets.UTF_8).replace("+", "%20");
        return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=SYU_UTM&digits=6&period=30";
    }

    public record LoginRequest(String username, String password, String otp) {}
    private record AccountAuth(long id, String username, String passwordHash, String otpSecret,
                               int sessionLimit, boolean unlimitedSession, OffsetDateTime passwordExpiresAt,
                               boolean active, boolean otpEnrolled) {}
}
