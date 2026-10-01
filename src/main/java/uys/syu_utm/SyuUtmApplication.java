package uys.syu_utm;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class SyuUtmApplication {

    public static void main(String[] args) {
        SpringApplication.run(SyuUtmApplication.class, args);
    }

}
