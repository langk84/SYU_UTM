package uys.syu_utm.service;

import java.util.List;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Keeps firewall priorities unique (1..N). The collector applies policies in this order
 * and the first matching rule wins, so a tie would silently depend on creation order.
 */
@Service
public class FirewallPriorityService {

    /** Ties: whitelist before blacklist, so an allow rule is never hidden by an equal deny. */
    public static final String EVALUATION_ORDER =
            "priority, CASE WHEN list_type = 'WHITELIST' THEN 0 ELSE 1 END, id";

    private final JdbcTemplate jdbcTemplate;

    public FirewallPriorityService(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    /** Renumbers all policies 1..N in evaluation order; returns how many rows changed. */
    public int normalize() {
        List<long[]> rows = jdbcTemplate.query(
                "SELECT id, priority FROM firewall_policy ORDER BY " + EVALUATION_ORDER,
                (rs, rowNum) -> new long[] {rs.getLong("id"), rs.getInt("priority")});
        int changed = 0;
        for (int index = 0; index < rows.size(); index++) {
            long[] row = rows.get(index);
            if (row[1] != index + 1) {
                changed += jdbcTemplate.update("UPDATE firewall_policy SET priority = ? WHERE id = ?",
                        index + 1, row[0]);
            }
        }
        return changed;
    }
}
