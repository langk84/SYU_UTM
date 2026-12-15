package uys.syu_utm.service;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.management.ManagementFactory;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class SystemMetricCollector {

    private static final Logger log = LoggerFactory.getLogger(SystemMetricCollector.class);
    private static final Pattern TWO_NUMBERS = Pattern.compile(".*?(\\d+)\\s+(\\d+)\\s*$");

    private final JdbcTemplate jdbcTemplate;
    private final String deviceName;
    private final String deviceIp;
    private final Deque<PacketRate> packetRates = new ArrayDeque<>();
    private NetworkTotals previousNetwork = NetworkTotals.EMPTY;
    private Instant previousPacketTime;
    private volatile NetworkTotals latestNetwork = NetworkTotals.EMPTY;

    public SystemMetricCollector(JdbcTemplate jdbcTemplate,
                                 @Value("${utm.dashboard.device-name:UTM-APPLICATION-SERVER}") String deviceName,
                                 @Value("${utm.dashboard.device-ip:127.0.0.1}") String deviceIp) {
        this.jdbcTemplate = jdbcTemplate;
        this.deviceName = deviceName;
        this.deviceIp = deviceIp;
    }

    @Scheduled(initialDelayString = "${utm.dashboard.resource-initial-delay-ms:1500}",
            fixedDelayString = "${utm.dashboard.resource-interval-ms:10000}")
    public void collect() {
        try {
            long deviceId = ensureServerDevice();
            ResourceReading reading = readResources();
            jdbcTemplate.update("""
                    INSERT INTO resource_metric
                        (device_id, collected_at, cpu_percent, memory_percent, disk_percent,
                         network_in_bytes, network_out_bytes)
                    VALUES (?, CURRENT_TIMESTAMP, ?, ?, ?, ?, ?)
                    """, deviceId, reading.cpu(), reading.memory(), reading.disk(),
                    reading.networkInBytes(), reading.networkOutBytes());
            jdbcTemplate.update("""
                    DELETE FROM resource_metric
                    WHERE collected_at < DATEADD('DAY', -1, CURRENT_TIMESTAMP)
                    """);
        } catch (Exception exception) {
            log.warn("System resource collection failed: {}", exception.getMessage());
        }
    }

    @Scheduled(initialDelay = 500, fixedRate = 1000)
    public void collectPacketRate() {
        try {
            NetworkTotals current = readNetworkTotals();
            Instant now = Instant.now();
            synchronized (packetRates) {
                long packets = 0;
                if (previousPacketTime != null) {
                    long currentTotal = current.receivedPackets() + current.sentPackets();
                    long previousTotal = previousNetwork.receivedPackets() + previousNetwork.sentPackets();
                    double elapsed = Math.max(0.001,
                            (double) (now.toEpochMilli() - previousPacketTime.toEpochMilli()) / 1000.0);
                    packets = Math.max(0, Math.round((currentTotal - previousTotal) / elapsed));
                }
                packetRates.addLast(new PacketRate(now.truncatedTo(ChronoUnit.SECONDS), packets));
                while (packetRates.size() > 10) packetRates.removeFirst();
                previousNetwork = current;
                previousPacketTime = now;
                latestNetwork = current;
                log.debug("Network packet rate collected: {} pps", packets);
            }
        } catch (Exception exception) {
            log.debug("Network packet collection failed: {}", exception.getMessage());
        }
    }

    public List<PacketRate> packetRates() {
        synchronized (packetRates) {
            Instant end = packetRates.isEmpty()
                    ? Instant.now().truncatedTo(ChronoUnit.SECONDS)
                    : packetRates.getLast().time();
            Map<Long, Long> rates = new LinkedHashMap<>();
            for (int offset = -9; offset <= 0; offset++) {
                rates.put(end.plusSeconds(offset).getEpochSecond(), 0L);
            }
            for (PacketRate rate : packetRates) {
                long second = rate.time().getEpochSecond();
                if (rates.containsKey(second)) rates.put(second, rate.pps());
            }
            List<PacketRate> result = new ArrayList<>();
            rates.forEach((second, pps) -> result.add(new PacketRate(Instant.ofEpochSecond(second), pps)));
            return result;
        }
    }

    private long ensureServerDevice() {
        List<Long> existing = jdbcTemplate.query("""
                SELECT id FROM managed_device
                WHERE name = ? AND device_type = 'SERVER'
                """, (rs, rowNum) -> rs.getLong("id"), deviceName);
        if (!existing.isEmpty()) {
            jdbcTemplate.update("""
                    UPDATE managed_device SET status = 'ONLINE', last_seen_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """, existing.get(0));
            return existing.get(0);
        }

        List<Long> serverIds = jdbcTemplate.query("""
                SELECT id FROM managed_device WHERE device_type = 'SERVER' ORDER BY id LIMIT 1
                """, (rs, rowNum) -> rs.getLong("id"));
        if (!serverIds.isEmpty()) return serverIds.get(0);

        jdbcTemplate.update("""
                INSERT INTO managed_device(name, ip_address, device_type, status, last_seen_at)
                VALUES (?, ?, 'SERVER', 'ONLINE', CURRENT_TIMESTAMP)
                """, deviceName, deviceIp);
        return jdbcTemplate.queryForObject(
                "SELECT id FROM managed_device WHERE name = ?", Long.class, deviceName);
    }

    private ResourceReading readResources() throws Exception {
        com.sun.management.OperatingSystemMXBean os =
                (com.sun.management.OperatingSystemMXBean) ManagementFactory.getOperatingSystemMXBean();
        double cpu = percent(os.getCpuLoad());
        long totalMemory = os.getTotalMemorySize();
        long freeMemory = os.getFreeMemorySize();
        double memory = totalMemory <= 0 ? 0 : percent((double) (totalMemory - freeMemory) / totalMemory);

        FileStore fileStore = Files.getFileStore(Path.of(".").toAbsolutePath());
        long totalDisk = fileStore.getTotalSpace();
        long usableDisk = fileStore.getUsableSpace();
        double disk = totalDisk <= 0 ? 0 : percent((double) (totalDisk - usableDisk) / totalDisk);
        NetworkTotals network = latestNetwork;
        if (network == NetworkTotals.EMPTY) network = readNetworkTotals();
        return new ResourceReading(round(cpu), round(memory), round(disk),
                network.receivedBytes(), network.sentBytes());
    }

    private NetworkTotals readNetworkTotals() {
        try {
            if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
                return readWindowsNetworkTotals();
            }
            Path procNetDev = Path.of("/proc/net/dev");
            if (!Files.isReadable(procNetDev)) return NetworkTotals.EMPTY;
            long received = 0;
            long sent = 0;
            long receivedPackets = 0;
            long sentPackets = 0;
            for (String line : Files.readAllLines(procNetDev)) {
                if (!line.contains(":")) continue;
                String[] values = line.substring(line.indexOf(':') + 1).trim().split("\\s+");
                if (values.length >= 10) {
                    received += Long.parseLong(values[0]);
                    receivedPackets += Long.parseLong(values[1]);
                    sent += Long.parseLong(values[8]);
                    sentPackets += Long.parseLong(values[9]);
                }
            }
            return new NetworkTotals(received, sent, receivedPackets, sentPackets);
        } catch (Exception ignored) {
            return NetworkTotals.EMPTY;
        }
    }

    private NetworkTotals readWindowsNetworkTotals() throws Exception {
        Process process = new ProcessBuilder("netstat", "-e").redirectErrorStream(true).start();
        List<long[]> counters = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            String line;
            while ((line = reader.readLine()) != null) {
                Matcher matcher = TWO_NUMBERS.matcher(line);
                if (matcher.matches()) {
                    counters.add(new long[]{Long.parseLong(matcher.group(1)), Long.parseLong(matcher.group(2))});
                }
            }
        }
        process.waitFor();
        if (!counters.isEmpty()) {
            long receivedPackets = 0;
            long sentPackets = 0;
            for (int index = 1; index < Math.min(3, counters.size()); index++) {
                receivedPackets += counters.get(index)[0];
                sentPackets += counters.get(index)[1];
            }
            return new NetworkTotals(counters.get(0)[0], counters.get(0)[1], receivedPackets, sentPackets);
        }
        return NetworkTotals.EMPTY;
    }

    private double percent(double ratio) {
        if (!Double.isFinite(ratio) || ratio < 0) return 0;
        return Math.max(0, Math.min(100, ratio * 100));
    }

    private double round(double value) {
        return Math.round(value * 100.0) / 100.0;
    }

    private record ResourceReading(double cpu, double memory, double disk,
                                   long networkInBytes, long networkOutBytes) {}
    private record NetworkTotals(long receivedBytes, long sentBytes,
                                 long receivedPackets, long sentPackets) {
        private static final NetworkTotals EMPTY = new NetworkTotals(0, 0, 0, 0);
    }
    public record PacketRate(Instant time, long pps) {}
}
