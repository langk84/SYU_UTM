package uys.syu_utm.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/**
 * Deletes collected packet and EDR block logs older than the retention window
 * (the longest period the screens can query) every day at midnight KST.
 */
@Service
public class LogRetentionJob {

    private static final Logger log = LoggerFactory.getLogger(LogRetentionJob.class);

    private final JdbcTemplate jdbcTemplate;
    private final int retentionDays;

    public LogRetentionJob(JdbcTemplate jdbcTemplate,
                           @Value("${utm.logs.retention-days:7}") int retentionDays) {
        this.jdbcTemplate = jdbcTemplate;
        this.retentionDays = Math.max(1, retentionDays);
    }

    @Scheduled(cron = "0 0 0 * * *", zone = "Asia/Seoul")
    public void purgeDaily() {
        purge();
    }

    /** Catch up after the server was down at midnight. */
    @EventListener(ApplicationReadyEvent.class)
    public void purgeOnStartup() {
        purge();
    }

    public int purge() {
        try {
            int packets = jdbcTemplate.update(
                    "DELETE FROM firewall_packet WHERE collected_at < DATEADD('DAY', ?, CURRENT_TIMESTAMP)",
                    -retentionDays);
            int sessions = jdbcTemplate.update(
                    "DELETE FROM edr_block_session WHERE collected_at < DATEADD('DAY', ?, CURRENT_TIMESTAMP)",
                    -retentionDays);
            log.info("Log retention: deleted {} firewall packets and {} EDR block sessions older than {} days",
                    packets, sessions, retentionDays);
            return packets + sessions;
        } catch (Exception exception) {
            log.warn("Log retention failed: {}", exception.getMessage());
            return 0;
        }
    }
}
