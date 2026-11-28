package uys.syu_utm;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import uys.syu_utm.controller.SiemApiController;

// SiemApiController 테스트
@SpringBootTest
@Transactional // 테스트 후 DB 롤백
class SiemApiControllerTests {

    @Autowired
    private SiemApiController controller;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    // 기본 조회 응답 형식 확인
    @Test
    void returnsUnifiedLogsWithAllCountQueryParametersBound() {
        Map<String, Object> response = controller.logs(1, 50, 168, "", "", "");

        assertThat(response).containsEntry("page", 1).containsEntry("size", 50);
        assertThat(response.get("total")).isInstanceOf(Integer.class);
        assertThat(response.get("items")).isInstanceOf(List.class);
    }

    // 큰 페이지 번호 → 오버플로 없이 빈 목록
    @Test
    void largePageReturnsEmptyItemsWithoutIntegerOverflow() {
        Map<String, Object> response = controller.logs(Integer.MAX_VALUE, 50, 168, "", "", "");

        assertThat((List<?>) response.get("items")).isEmpty();
        assertThat(response).containsEntry("page", Integer.MAX_VALUE);
    }

    // 도착지 CIDR + 구분 + 탐지 필터 확인
    @Test
    @SuppressWarnings("unchecked")
    void destinationCidrFilterPreservesPublicFieldsAndExcludesOtherSources() {
        // 테스트용 방화벽 패킷 추가
        jdbcTemplate.update("""
                INSERT INTO firewall_packet
                    (collected_at, protocol, source_ip, source_port, destination_ip, destination_port, action)
                VALUES (CURRENT_TIMESTAMP, 'UDP', '192.0.2.55', 12345, '198.51.100.77', 443, 'ACCEPT')
                """);

        Map<String, Object> response = controller.logs(1, 50, 1, "198.51.100.0/24", "FIREWALL", "NORMAL");
        List<Map<String, Object>> items = (List<Map<String, Object>>) response.get("items");

        // 넣은 패킷이 출발지/도착지 값 그대로 조회됨
        assertThat(items).anySatisfy(log -> assertThat(log)
                .containsEntry("from", "192.0.2.55:12345")
                .containsEntry("to", "198.51.100.77:443"));
        // 모든 결과가 필터 조건에 맞고, 내부 필드는 응답에 없음
        assertThat(items).allSatisfy(log -> assertThat(log)
                .containsEntry("source", "FIREWALL")
                .containsEntry("detection", "NORMAL")
                .doesNotContainKey("searchableIps"));
    }
}
