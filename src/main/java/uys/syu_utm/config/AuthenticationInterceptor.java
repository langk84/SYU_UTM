package uys.syu_utm.config;

import java.io.IOException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import uys.syu_utm.controller.AuthApiController;

@Component
public class AuthenticationInterceptor implements HandlerInterceptor {

    private final JdbcTemplate jdbcTemplate;

    public AuthenticationInterceptor(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws IOException {
        String path = request.getRequestURI();
        if (isPublic(path)) return true;
        Object accountId = request.getSession(false) == null ? null : request.getSession(false).getAttribute(AuthApiController.ACCOUNT_ID);
        if (accountId == null) {
            if (path.startsWith("/api/")) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setContentType("application/json;charset=UTF-8");
                response.getWriter().write("{\"message\":\"로그인이 필요합니다.\"}");
            } else {
                response.sendRedirect("/login");
            }
            return false;
        }
        if (!path.startsWith("/api/") && !"/".equals(path) && !hasPagePermission((Long) accountId, path)) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "이 페이지에 접근할 권한이 없습니다.");
            return false;
        }
        return true;
    }

    private boolean hasPagePermission(Long accountId, String path) {
        Integer registered = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM application_page WHERE route_path = ?", Integer.class, path);
        if (registered == null || registered == 0) return true;
        Integer allowed = jdbcTemplate.queryForObject("""
                SELECT COUNT(*) FROM account_page_permission ap
                JOIN application_page p ON p.id = ap.page_id
                WHERE ap.account_id = ? AND p.route_path = ? AND ap.can_view = TRUE
                """, Integer.class, accountId, path);
        return allowed != null && allowed > 0;
    }

    private boolean isPublic(String path) {
        return "/login".equals(path) || "/403".equals(path) || "/api/auth/login".equals(path) || "/error".equals(path)
                || path.startsWith("/css/") || path.startsWith("/js/") || path.startsWith("/favicon")
                || path.startsWith("/h2-console/") || "/h2-console".equals(path)
                || path.startsWith("/api/edr/agent/") || path.startsWith("/api/firewall/agent/");
    }
}
