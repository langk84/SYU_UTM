package uys.syu_utm.controller;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;


@RestController                 // 반환값을 뷰가 아닌 JSON 응답 본문으로 직렬화
@RequestMapping("/api/siem")    // 이 컨트롤러의 공통 URL 접두사
public class SiemApiController {
    // 서버가 허용하는 탐지 조건 값 목록 (HTML 탐지 조건 드롭다운 값과 대응)
    private static final List<String> DETECTIONS = List.of(
            "LAND", "PORT_SCAN", "SYN_FLOOD", "XMAS_SCAN", "NULL_SCAN", "SMURF",
            "DNS_AMPLIFICATION", "MARTIAN", "DROP", "NORMAL", "EDR");

    // 두 로그 테이블을 같은 컬럼 구조로 맞춰 UNION ALL로 합치는 기본 SQL.
    // 각 SELECT의 ? 에는 "-조회시간"이 들어가 '현재 - N시간' 이후 로그만 가져온다. (H2 DATEADD 문법)
    private static final String LOGS_SQL = """
            SELECT p.id AS log_id, p.collected_at, p.source_ip AS ip,
                   p.source_ip || ':' || COALESCE(CAST(p.source_port AS VARCHAR), '-') AS from_value,
                   p.destination_ip || ':' || COALESCE(CAST(p.destination_port AS VARCHAR), '-') AS to_value,
                   p.source_ip || ' ' || p.destination_ip AS searchable_ips, 'FIREWALL' AS source,
                   CASE
                       WHEN p.source_ip = p.destination_ip THEN 'LAND'
                       WHEN p.source_ip IN ('0.0.0.0', '255.255.255.255')
                           OR p.source_ip LIKE '127.%' OR p.source_ip LIKE '224.%'
                           OR p.source_ip LIKE '239.%' THEN 'MARTIAN'
                       WHEN p.protocol = 'ICMP' AND p.destination_ip = '255.255.255.255' THEN 'SMURF'
                       WHEN p.protocol = 'UDP' AND p.source_port = 53
                           AND p.destination_port >= 1024 THEN 'DNS_AMPLIFICATION'
                       WHEN p.protocol = 'TCP' AND COALESCE(p.tcp_flags, '') LIKE '%SYN%'
                           AND COALESCE(p.tcp_flags, '') NOT LIKE '%ACK%'
                           AND (SELECT COUNT(*) FROM firewall_packet f
                                WHERE f.source_ip = p.source_ip AND f.destination_ip = p.destination_ip
                                  AND f.protocol = 'TCP' AND COALESCE(f.tcp_flags, '') LIKE '%SYN%'
                                  AND COALESCE(f.tcp_flags, '') NOT LIKE '%ACK%'
                                  AND f.collected_at BETWEEN DATEADD('SECOND', -60, p.collected_at)
                                                         AND p.collected_at) >= 100 THEN 'SYN_FLOOD'
                       WHEN p.protocol = 'TCP' AND COALESCE(p.tcp_flags, '') LIKE '%FIN%'
                           AND COALESCE(p.tcp_flags, '') LIKE '%PSH%'
                           AND COALESCE(p.tcp_flags, '') LIKE '%URG%' THEN 'XMAS_SCAN'
                       WHEN p.protocol = 'TCP' AND COALESCE(p.tcp_flags, '') = '' THEN 'NULL_SCAN'
                       WHEN (SELECT COUNT(DISTINCT f.destination_port) FROM firewall_packet f
                             WHERE f.source_ip = p.source_ip
                               AND f.collected_at BETWEEN DATEADD('SECOND', -60, p.collected_at)
                                                      AND p.collected_at) >= 10 THEN 'PORT_SCAN'
                       WHEN p.action IN ('DROP', 'REJECT') THEN 'DROP'
                       ELSE 'NORMAL'
                   END AS detection,
                   p.action, COALESCE(p.related_policy_code || ' ' || p.related_policy_name, p.related_policy_code, p.related_policy_name, '-') AS related_policy
            FROM firewall_packet p WHERE p.collected_at >= DATEADD('HOUR', ?, CURRENT_TIMESTAMP)
            UNION ALL
            SELECT s.id AS log_id, s.collected_at, s.endpoint_ip AS ip, s.endpoint_ip AS from_value,
                   '-' AS to_value, s.endpoint_ip AS searchable_ips, 'EDR' AS source,
                   'EDR' AS detection, 'BLOCK' AS action,
                   COALESCE(s.related_policy_code || ' ' || s.related_policy_name, '-') AS related_policy
            FROM edr_block_session s WHERE s.collected_at >= DATEADD('HOUR', ?, CURRENT_TIMESTAMP)
            """;
    // [방화벽 쪽 컬럼]
    //   ip             : 출발지 IP를 기준 IP로 사용
    //   from_value     : "출발지IP:포트" (포트가 NULL이면 "-")
    //   to_value       : "도착지IP:포트"
    //   searchable_ips : "출발지IP 도착지IP" → IP 검색 시 둘 중 하나만 맞아도 매칭
    //   related_policy : "정책코드 정책이름", 정책이 없으면 "-"
    //   detection      : CASE 문으로 탐지 유형 판정 (위에서부터 처음 맞는 조건 하나만 적용)
    //     LAND              - 출발지 IP = 도착지 IP
    //     MARTIAN           - 출발지가 0.0.0.0, 255.255.255.255, 127.x, 224.x, 239.x (비정상 출발지)
    //     SMURF             - ICMP이고 도착지가 브로드캐스트(255.255.255.255)
    //     DNS_AMPLIFICATION - UDP, 출발지 포트 53, 도착지 포트 1024 이상 (DNS 응답 증폭)
    //     SYN_FLOOD         - SYN(ACK 없음) 패킷이 같은 출발지→도착지로 60초 안에 100개 이상
    //     XMAS_SCAN         - TCP 플래그에 FIN·PSH·URG가 모두 있음
    //     NULL_SCAN         - TCP인데 플래그가 비어 있음
    //     PORT_SCAN         - 같은 출발지가 60초 안에 서로 다른 도착지 포트 10개 이상 접근
    //     DROP              - 위 공격이 아니고 action이 DROP 또는 REJECT
    //     NORMAL            - 그 외 일반 패킷
    //   ※ SYN_FLOOD, PORT_SCAN은 행마다 서브쿼리로 firewall_packet을 다시 세므로 데이터가 많으면 느려질 수 있음
    // [EDR 쪽 컬럼]
    //   단말 IP(endpoint_ip)를 ip/from/검색대상으로 사용, 도착지는 "-", 처리결과는 항상 BLOCK

    // SQL 실행용 Spring JDBC 도구
    private final JdbcTemplate jdbcTemplate;

    // 생성자 주입: 스프링이 JdbcTemplate 빈을 자동으로 넣어 줌
    public SiemApiController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }


    @GetMapping("/logs")
    public Map<String, Object> logs(
            @RequestParam(defaultValue = "1") int page, //페이지 번호 (1부터)
            @RequestParam(defaultValue = "50") int size, //페이지 크기 (50 고정)
            @RequestParam(defaultValue = "1") int hours,//조회 기간 (1 / 24 / 168 시간)
            @RequestParam(defaultValue = "") String ip,
            @RequestParam(defaultValue = "") String source,//로그 구분 (""=전체, FIREWALL, EDR)
            @RequestParam(defaultValue = "") String detection) {//탐지 조건 (""=전체, LAND·PORT_SCAN 등 탐지 유형, DROP, NORMAL, EDR)
        // 1) 파라미터 검증 (잘못되면 400 Bad Request)
        validateFilters(page, size, hours, source, detection);

        // 2) IP 검색어를 IP 대역(IpRange) 목록으로 변환
        List<IpRange> ranges = parseIpRanges(ip);

        // 3) DB에서 기간·구분·탐지 조건에 맞는 로그를 "전부" 가져온 뒤
        // 4) IP 필터는 Java에서 걸러냄 (CIDR 비교를 SQL로 하기 어렵기 때문)
        List<LogRow> matched = findLogs(hours, source, detection).stream()
                .filter(log -> matchesIpFilter(log.searchableIps(), ranges))
                .toList();

        // 5) 메모리에서 페이지 자르기.
        //    from/to를 matched.size()로 제한해서 범위를 넘는 페이지는 빈 목록이 됨.
        //    (long) 캐스팅은 page*size 곱셈의 int 오버플로 방지용
        int from = (int) Math.min((long) (page - 1) * size, matched.size());
        int to = (int) Math.min((long) from + size, matched.size());

        // 6) 화면에 보낼 필드(Map)만 꺼냄 (searchableIps는 내부용이라 제외)
        List<Map<String, Object>> items = matched.subList(from, to).stream()
                .map(LogRow::fields)
                .toList();

        // 7) JS render(data)가 사용하는 형태로 반환
        return Map.of("items", items, "total", matched.size(), "page", page, "size", size);
    }

    /**
     * LOGS_SQL을 서브쿼리로 감싸 로그 구분·탐지 조건을 적용하고 최신순으로 정렬해 조회.
     */
    private List<LogRow> findLogs(int hours, String source, String detection) {
        String sql = """
                SELECT collected_at, ip, source, detection, from_value, to_value,
                       action, related_policy, searchable_ips
                FROM (
                """ + LOGS_SQL + """
                ) logs
                WHERE (? = '' OR source = ?) AND (? = '' OR detection = ?)
                ORDER BY collected_at DESC, log_id DESC
                """;
        // (? = '' OR 컬럼 = ?) 패턴: 값이 빈 문자열이면 조건을 무시(전체), 아니면 일치하는 것만.
        // 바인딩 순서: 방화벽 기간, EDR 기간, source 2번, detection 2번
        // hours에 마이너스를 붙여 DATEADD로 "N시간 전" 시각을 만든다.
        return jdbcTemplate.query(sql, this::mapLog, -hours, -hours, source, source, detection, detection);
    }

    /**
     * ResultSet의 한 행을 LogRow로 변환. (JdbcTemplate이 행마다 호출하는 RowMapper)
     * Map 키 이름이 곧 JSON 키 이름 → JS에서 log.collectedAt, log.ip ... 로 사용.
     */
    private LogRow mapLog(ResultSet rs, int rowNum) throws SQLException {
        Map<String, Object> fields = Map.of(
                "collectedAt", rs.getObject("collected_at").toString(), // 수집 시각 (문자열로 전송)
                "ip", rs.getString("ip"),                               // 기준 IP
                "source", rs.getString("source"),                       // FIREWALL / EDR
                "detection", rs.getString("detection"),                 // 탐지 유형 (LAND, PORT_SCAN ... / DROP / NORMAL / EDR)
                "from", rs.getString("from_value"),                     // 출발지
                "to", rs.getString("to_value"),                         // 도착지
                "action", rs.getString("action"),                       // 처리 결과 (ACCEPT/DROP/BLOCK)
                "relatedPolicy", rs.getString("related_policy"));       // 관련 정책
        // searchable_ips는 IP 필터링에만 쓰이고 응답에는 포함하지 않음
        return new LogRow(fields, rs.getString("searchable_ips"));
    }

    /**
     * 요청 파라미터 검증. 허용되지 않은 값이면 400 에러
     */
    private void validateFilters(int page, int size, int hours, String source, String detection) {
        // 페이지는 1 이상, 크기는 50만 허용
        if (page < 1 || size != 50) {
            throw badRequest("페이지는 1 이상이고 페이지 크기는 50으로 고정됩니다.");
        }
        // 화면 버튼(최근 1시간/1일/7일)에 해당하는 값만 허용
        if (hours != 1 && hours != 24 && hours != 168) {
            throw badRequest("조회 기간은 1시간, 1일 또는 7일이어야 합니다.");
        }
        // 빈 값(전체)이 아니면 FIREWALL / EDR 중 하나여야 함
        if (!source.isEmpty() && !List.of("FIREWALL", "EDR").contains(source)) {
            throw badRequest("로그 구분이 올바르지 않습니다.");
        }
        // 빈 값(전체)이 아니면 DETECTIONS 목록에 있어야 함
        if (!detection.isEmpty() && !DETECTIONS.contains(detection)) {
            throw badRequest("탐지 조건이 올바르지 않습니다.");
        }
    }

    /**
     * IP 검색 문자열을 IpRange 목록으로 변환.
     * 빈 값이면 빈 목록(= IP 필터 없음).
     */
    private List<IpRange> parseIpRanges(String value) {
        if (value == null || value.isBlank()) return List.of();
        List<IpRange> ranges = new ArrayList<>();
        // 쉼표 또는 공백(여러 개 연속 포함)으로 분리
        for (String token : value.trim().split("[,\\s]+")) {
            // "주소/프리픽스" 분리. -1 옵션: "1.2.3.4/" 처럼 뒤가 비어도 빈 문자열을 유지
            String[] parts = token.split("/", -1);
            try {
                // 문자열 주소 → 바이트 배열 (IPv4 = 4바이트, IPv6 = 16바이트)
                // 주의: 도메인 이름을 넣으면 DNS 조회가 일어남
                byte[] address = InetAddress.getByName(parts[0]).getAddress();
                // 프리픽스가 없으면 단일 주소로 취급 (IPv4는 /32, IPv6는 /128)
                int prefix = parts.length == 1 ? address.length * 8 : Integer.parseInt(parts[1]);
                // "/"가 2개 이상이거나 프리픽스가 범위를 벗어나면 오류
                if (parts.length > 2 || prefix < 0 || prefix > address.length * 8) {
                    throw badRequest("IP 또는 CIDR 형식이 올바르지 않습니다.");
                }
                ranges.add(new IpRange(address, prefix));
            } catch (UnknownHostException | NumberFormatException error) {
                // 주소 해석 실패 또는 프리픽스가 숫자가 아닌 경우
                throw badRequest("IP 또는 CIDR 형식이 올바르지 않습니다.");
            }
        }
        return ranges;
    }

    /**
     * 로그의 검색 대상 IP들 중 하나라도 검색 범위 중 하나에 속하면 true.
     * 검색 범위가 없으면 모든 로그를 통과.
     */
    private boolean matchesIpFilter(String searchableIps, List<IpRange> ranges) {
        if (ranges.isEmpty()) return true;
        // searchable_ips는 "출발지 도착지" 형태로 공백 구분되어 있음
        for (String candidate : searchableIps.split(" ")) {
            try {
                byte[] address = InetAddress.getByName(candidate).getAddress();
                for (IpRange range : ranges) {
                    if (range.matches(address)) return true;
                }
            } catch (UnknownHostException ignored) {
                // A malformed stored address cannot match an IP filter.
                // (DB에 잘못 저장된 주소는 매칭 불가로 보고 건너뜀)
            }
        }
        return false;
    }

    // 400 Bad Request 예외 생성 헬퍼. 메시지는 프론트에서 토스트로 표시됨
    private ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    // 조회된 로그 1건: 응답으로 보낼 필드 + IP 필터링용 내부 값
    private record LogRow(Map<String, Object> fields, String searchableIps) {}

    /**
     * IP 대역(CIDR). network = 기준 주소 바이트, prefix = 비교할 앞쪽 비트 수.
     */
    private record IpRange(byte[] network, int prefix) {
        // address가 이 대역에 속하는지 비트 단위로 비교
        boolean matches(byte[] address) {
            // IPv4(4바이트)와 IPv6(16바이트)는 서로 매칭하지 않음
            if (network.length != address.length) return false;
            for (int bit = 0; bit < prefix; bit++) {
                int index = bit / 8;              // 몇 번째 바이트인지
                int mask = 1 << (7 - bit % 8);    // 그 바이트 안에서 확인할 비트 (왼쪽부터)
                // 해당 비트가 하나라도 다르면 대역 밖
                if ((network[index] & mask) != (address[index] & mask)) return false;
            }
            // 프리픽스 길이만큼의 비트가 모두 같으면 대역 안
            return true;
        }
    }
}