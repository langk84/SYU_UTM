package uys.syu_utm.config;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class PolicyCodeService {

    private final JdbcTemplate jdbcTemplate;

    public PolicyCodeService(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public synchronized String nextFirewallCode() {
        return nextCode("firewall_policy", "FW");
    }

    public synchronized String nextEdrCode() {
        return nextCode("edr_policy", "EDR");
    }

    private String nextCode(String table, String prefix) {
        Pattern pattern = Pattern.compile("^" + prefix + "-(\\d{3,9})$");
        int max = jdbcTemplate.queryForList("SELECT policy_code FROM " + table, String.class).stream()
                .map(pattern::matcher)
                .filter(Matcher::matches)
                .mapToInt(matcher -> Integer.parseInt(matcher.group(1)))
                .max().orElse(0);
        return format(prefix, max + 1);
    }

    private String format(String prefix, int sequence) {
        return prefix + "-" + String.format("%03d", sequence);
    }
}
