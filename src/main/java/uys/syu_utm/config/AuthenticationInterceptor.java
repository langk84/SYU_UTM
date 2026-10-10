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

        return true;
    }

    private boolean isPublic(String path) {
        return "/login".equals(path) || "/403".equals(path) || "/api/auth/login".equals(path) || "/error".equals(path)
                || path.startsWith("/css/") || path.startsWith("/js/") || path.startsWith("/favicon")
                || path.startsWith("/h2-console/") || "/h2-console".equals(path)
                || path.startsWith("/api/edr/agent/") || path.startsWith("/api/firewall/agent/");
    }
}
