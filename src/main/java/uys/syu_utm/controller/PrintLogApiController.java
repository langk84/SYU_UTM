package uys.syu_utm.controller;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpSession;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

@RestController
@RequestMapping("/api/print-logs")
public class PrintLogApiController {

    private final JdbcTemplate jdbcTemplate;

    public PrintLogApiController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody PrintRequest request, HttpSession session) {
        Long accountId = requireAccount(session);
        Map<String, Object> account = jdbcTemplate.queryForMap(
                "SELECT username FROM administrator_account WHERE id = ?", accountId);
        Map<String, Object> connection = jdbcTemplate.queryForMap(
                "SELECT client_ip FROM administrator_session WHERE id = ?", session.getAttribute("databaseSessionId"));
        OffsetDateTime printedAt = OffsetDateTime.now();
        jdbcTemplate.update("""
                INSERT INTO print_log(account_id, username, client_ip, page_path, printed_at)
                VALUES (?, ?, ?, ?, ?)
                """, accountId, account.get("username"), connection.get("client_ip"), normalizePath(request.pagePath()), printedAt);
        return Map.of("username", account.get("username"), "ip", connection.get("client_ip"), "printedAt", printedAt);
    }

    @GetMapping
    public Map<String, Object> list(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "50") int size,
            HttpSession session) {
        requireAccount(session);
        if (page < 1 || size != 50) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "페이지 크기는 50으로 고정됩니다.");
        long offset = (long) (page - 1) * size;
        Integer total = jdbcTemplate.queryForObject("SELECT COUNT(*) FROM print_log", Integer.class);
        List<Map<String, Object>> items = jdbcTemplate.query("""
                SELECT username, client_ip, page_path, printed_at
                FROM print_log ORDER BY printed_at DESC, id DESC LIMIT ? OFFSET ?
                """, (rs, rowNum) -> Map.of(
                "username", rs.getString("username"),
                "ip", rs.getString("client_ip"),
                "pagePath", rs.getString("page_path"),
                "printedAt", rs.getObject("printed_at").toString()), size, offset);
        return Map.of("items", items, "total", total == null ? 0 : total, "page", page, "size", size);
    }

    private Long requireAccount(HttpSession session) {
        Object accountId = session.getAttribute(AuthApiController.ACCOUNT_ID);
        if (!(accountId instanceof Long id)) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "로그인이 필요합니다.");
        return id;
    }

    private String normalizePath(String path) {
        if (path == null || path.isBlank() || path.length() > 150 || !path.startsWith("/")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "출력 페이지 경로가 올바르지 않습니다.");
        }
        return path;
    }

    public record PrintRequest(String pagePath) {}
}
