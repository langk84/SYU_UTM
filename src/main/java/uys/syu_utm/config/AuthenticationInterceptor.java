package uys.syu_utm.config;

import java.io.IOException;
import java.util.List;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import uys.syu_utm.controller.AuthApiController;

@Component
public class AuthenticationInterceptor implements HandlerInterceptor {

    private static final String DB_SESSION_ID = "databaseSessionId";
    private static final List<String> LOGIN_ONLY = List.of();
    private static final String FW_PACKETS = "/firewall/packets";
    private static final String FW_REGISTER = "/firewall/policies/register";
    private static final String FW_APPLY = "/firewall/policies/apply";
    private static final String FW_VALIDATION = "/firewall/policies/validation";
    private static final String FW_REPORT = "/firewall/policies/report";
    private static final String EDR_REGISTER = "/edr/policies/register";
    private static final String EDR_APPLY = "/edr/policies/apply";
    private static final String EDR_SESSIONS = "/edr/sessions";
    private static final String EDR_ENROLLMENT = "/edr/enrollment";

    private final JdbcTemplate jdbcTemplate;

    public AuthenticationInterceptor(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws IOException {
        String path = request.getRequestURI();
        if (isPublic(path)) return true;
        HttpSession session = request.getSession(false);
        Object accountId = session == null ? null : session.getAttribute(AuthApiController.ACCOUNT_ID);
        if (accountId != null && !isLiveSession(session, (Long) accountId)) {
            session.invalidate();
            accountId = null;
        }
        if (accountId == null) {
            if (path.startsWith("/api/")) {
                writeJson(response, HttpServletResponse.SC_UNAUTHORIZED, "로그인이 필요합니다.");
            } else {
                response.sendRedirect("/login");
            }
            return false;
        }
        if (path.startsWith("/api/")) {
            List<String> pages = apiPages(request.getMethod(), path);
            if (pages == null || (!pages.isEmpty() && !hasAnyPagePermission((Long) accountId, pages))) {
                writeJson(response, HttpServletResponse.SC_FORBIDDEN, "이 기능을 사용할 권한이 없습니다.");
                return false;
            }
            return true;
        }
        String pagePath = "/".equals(path) ? "/dashboard" : path;
        if (!hasPagePermission((Long) accountId, pagePath)) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "이 페이지에 접근할 권한이 없습니다.");
            return false;
        }
        return true;
    }

    /**
     * Rejects sessions revoked in the database (logout elsewhere, deactivated or deleted
     * account) and slides the stored expiry along with the servlet session timeout.
     */
    private boolean isLiveSession(HttpSession session, Long accountId) {
        Object databaseSessionId = session.getAttribute(DB_SESSION_ID);
        if (databaseSessionId == null) return false;
        int touched = jdbcTemplate.update("""
                UPDATE administrator_session s
                SET last_accessed_at = CURRENT_TIMESTAMP,
                    expires_at = GREATEST(s.expires_at, DATEADD('SECOND', ?, CURRENT_TIMESTAMP))
                WHERE s.id = ? AND s.account_id = ? AND s.revoked_at IS NULL
                  AND EXISTS (SELECT 1 FROM administrator_account a WHERE a.id = s.account_id AND a.active = TRUE)
                """, Math.max(session.getMaxInactiveInterval(), 0), databaseSessionId, accountId);
        return touched > 0;
    }

    /**
     * Maps each API to the pages that use it. Holding view permission for any of those
     * pages grants the API; an empty list means any logged-in account; null denies.
     */
    static List<String> apiPages(String method, String path) {
        boolean read = "GET".equals(method);
        if (path.startsWith("/api/auth/")) return LOGIN_ONLY;
        if (path.equals("/api/print-logs")) return read ? List.of("/accounts/print-logs") : LOGIN_ONLY;
        if (path.equals("/api/dashboard") || path.startsWith("/api/dashboard/")) return List.of("/dashboard");
        if (path.equals("/api/accounts") || path.startsWith("/api/accounts/")) return List.of("/accounts");
        if (path.startsWith("/api/siem/")) return List.of("/siem");

        if (path.equals("/api/firewall/packets")) return List.of(FW_PACKETS);
        if (path.equals("/api/firewall/policies/report")) return List.of(FW_REPORT);
        if (path.equals("/api/firewall/policies/revision") || path.equals("/api/firewall/policies/commit")) {
            return List.of(FW_REGISTER);
        }
        if (path.equals("/api/firewall/policies/order")) return List.of(FW_APPLY);
        if (path.matches("/api/firewall/policies/[^/]+/state")) return List.of(FW_APPLY);
        if (path.equals("/api/firewall/policies")) {
            return read ? List.of(FW_REGISTER, FW_APPLY, FW_VALIDATION, FW_REPORT) : List.of(FW_REGISTER);
        }
        if (path.matches("/api/firewall/policies/[^/]+")) return List.of(FW_REGISTER);

        if (path.startsWith("/api/edr/enrollment-requests") || path.startsWith("/api/edr/credentials")) {
            return List.of(EDR_ENROLLMENT);
        }
        if (path.startsWith("/api/edr/sessions")) return List.of(EDR_SESSIONS);
        if (path.matches("/api/edr/policies/[^/]+/state")) return List.of(EDR_APPLY);
        if (path.equals("/api/edr/policies")) {
            return read ? List.of(EDR_REGISTER, EDR_APPLY) : List.of(EDR_REGISTER);
        }
        if (path.startsWith("/api/edr/policies/")) return List.of(EDR_REGISTER);
        return null;
    }

    private boolean hasAnyPagePermission(Long accountId, List<String> paths) {
        for (String path : paths) {
            if (hasViewPermission(accountId, path)) return true;
        }
        return false;
    }

    private boolean hasPagePermission(Long accountId, String path) {
        Integer registered = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM application_page WHERE route_path = ?", Integer.class, path);
        if (registered == null || registered == 0) return true;
        return hasViewPermission(accountId, path);
    }

    private boolean hasViewPermission(Long accountId, String path) {
        Integer allowed = jdbcTemplate.queryForObject("""
                SELECT COUNT(*) FROM account_page_permission ap
                JOIN application_page p ON p.id = ap.page_id
                WHERE ap.account_id = ? AND p.route_path = ? AND ap.can_view = TRUE
                """, Integer.class, accountId, path);
        return allowed != null && allowed > 0;
    }

    private void writeJson(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"message\":\"" + message + "\"}");
    }

    private boolean isPublic(String path) {
        return "/login".equals(path) || "/403".equals(path) || "/api/auth/login".equals(path) || "/error".equals(path)
                || path.startsWith("/css/") || path.startsWith("/js/") || path.startsWith("/favicon")
                || path.startsWith("/h2-console/") || "/h2-console".equals(path)
                || path.startsWith("/api/edr/agent/") || path.startsWith("/api/firewall/agent/");
    }
}
