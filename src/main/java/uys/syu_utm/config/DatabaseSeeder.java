package uys.syu_utm.config;

import javax.sql.DataSource;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.io.ClassPathResource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import uys.syu_utm.security.PasswordService;
import uys.syu_utm.security.TotpService;

@Component
public class DatabaseSeeder implements ApplicationRunner {

    private static final int SEED_VERSION = 1;

    private final DataSource dataSource;
    private final JdbcTemplate jdbcTemplate;
    private final String seedResource;
    private final PasswordService passwordService;
    private final TotpService totpService;

    public DatabaseSeeder(DataSource dataSource, JdbcTemplate jdbcTemplate,
                          PasswordService passwordService, TotpService totpService,
                          @Value("${utm.database.seed-resource:data.sql}") String seedResource) {
        this.dataSource = dataSource;
        this.jdbcTemplate = jdbcTemplate;
        this.seedResource = seedResource;
        this.passwordService = passwordService;
        this.totpService = totpService;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        Integer applied = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM database_seed WHERE version = ?", Integer.class, SEED_VERSION);
        if (applied != null && applied > 0) return;

        ResourceDatabasePopulator populator = new ResourceDatabasePopulator(new ClassPathResource(seedResource));
        populator.setSqlScriptEncoding("UTF-8");
        populator.execute(dataSource);
        jdbcTemplate.query("SELECT id, username FROM administrator_account WHERE password_hash = 'UNINITIALIZED'", rs -> {
            String password = "admin".equals(rs.getString("username")) ? "Admin1234!" : "Security1234!";
            jdbcTemplate.update("UPDATE administrator_account SET password_hash = ?, otp_secret = ? WHERE id = ?",
                    passwordService.hash(password), totpService.newSecret(), rs.getLong("id"));
        });
        jdbcTemplate.update("INSERT INTO database_seed(version) VALUES (?)", SEED_VERSION);
    }
}
