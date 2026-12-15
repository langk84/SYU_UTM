package uys.syu_utm.service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/** Compiles report conditions using the IPv4 collector's endpoint pairing rules. */
public final class FirewallPacketMatcher {
    private final String protocol;
    private final List<Endpoint> sources;
    private final List<Endpoint> destinations;
    private final boolean hasPorts;

    public FirewallPacketMatcher(Map<String, Object> policy) {
        protocol = String.valueOf(policy.get("protocol"));
        String[] sourcePorts = values(policy.get("sourcePort"));
        String[] destinationPorts = values(policy.get("destinationPort"));
        hasPorts = Arrays.stream(sourcePorts).anyMatch(value -> !wildcard(value))
                || Arrays.stream(destinationPorts).anyMatch(value -> !wildcard(value));
        sources = endpoints(values(policy.get("sourceIp")), sourcePorts);
        destinations = endpoints(values(policy.get("destinationIp")), destinationPorts);
    }

    public boolean matches(String packetProtocol, String sourceIp, String sourcePort,
                           String destinationIp, String destinationPort) {
        if (!"ANY".equals(protocol) && !protocol.equals(packetProtocol)) return false;
        if (hasPorts && !"TCP".equals(packetProtocol) && !"UDP".equals(packetProtocol)) return false;
        return sources.stream().anyMatch(endpoint -> endpoint.matches(sourceIp, sourcePort))
                && destinations.stream().anyMatch(endpoint -> endpoint.matches(destinationIp, destinationPort));
    }

    private static List<Endpoint> endpoints(String[] ips, String[] ports) {
        List<Endpoint> endpoints = new ArrayList<>();
        for (int index = 0; index < ips.length; index++) {
            // The collector reuses the last port when fewer ports than IPs are stored.
            String port = ports[Math.min(index, ports.length - 1)];
            endpoints.add(new Endpoint(ipCondition(ips[index]), wildcard(port) ? null : port));
        }
        return endpoints;
    }

    private static String[] values(Object value) {
        return Arrays.stream((value == null ? "*" : value.toString()).split(",", -1))
                .map(String::trim).toArray(String[]::new);
    }

    private static boolean wildcard(String value) {
        return value.isEmpty() || "*".equals(value);
    }

    private static Predicate<String> ipCondition(String value) {
        if (wildcard(value)) return packet -> true;
        String[] parts = value.split("/", -1);
        try {
            if (parts.length > 2) return packet -> false;
            long network = ipv4(parts[0]);
            int prefix = parts.length == 1 ? 32 : Integer.parseInt(parts[1]);
            if (prefix < 0 || prefix > 32) return packet -> false;
            long mask = prefix == 0 ? 0 : (0xffffffffL << (32 - prefix)) & 0xffffffffL;
            return packet -> {
                try {
                    return (ipv4(packet) & mask) == (network & mask);
                } catch (IllegalArgumentException error) {
                    return false;
                }
            };
        } catch (IllegalArgumentException error) {
            return packet -> false;
        }
    }

    private static long ipv4(String value) {
        if (value == null) throw new IllegalArgumentException("Missing IPv4 address");
        String[] octets = value.split("\\.", -1);
        if (octets.length != 4) throw new IllegalArgumentException("Invalid IPv4 address");
        long address = 0;
        for (String octet : octets) {
            if (!octet.matches("[0-9]{1,3}")) throw new IllegalArgumentException("Invalid IPv4 octet");
            int number = Integer.parseInt(octet);
            if (number > 255) throw new IllegalArgumentException("Invalid IPv4 octet");
            address = (address << 8) | number;
        }
        return address;
    }

    private record Endpoint(Predicate<String> ip, String port) {
        boolean matches(String packetIp, String packetPort) {
            return ip.test(packetIp) && (port == null || port.equals(packetPort));
        }
    }
}
