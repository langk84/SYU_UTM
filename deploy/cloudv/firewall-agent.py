#!/usr/bin/env python3
"""Apply active SYU_UTM policies to an isolated iptables chain and ingest its logs."""

import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

SERVER_URL = os.getenv("UTM_SERVER_URL", "http://127.0.0.1:8080").rstrip("/")
TOKEN = os.getenv("UTM_FIREWALL_AGENT_TOKEN", "")
HOOK = os.getenv("UTM_FIREWALL_HOOK", "INPUT").upper()
CHAIN = "SYU_UTM"
POLL_SECONDS = max(5, int(os.getenv("UTM_FIREWALL_POLL_SECONDS", "10")))
NORMAL_LOGS_PER_SECOND = max(0, min(60, int(os.getenv("UTM_FIREWALL_NORMAL_LOGS_PER_SECOND", "1"))))
NORMAL_LOG_BURST = max(1, min(120, int(os.getenv("UTM_FIREWALL_NORMAL_LOG_BURST", "5"))))
EDR_CONTROL_PORT = int(os.getenv("UTM_EDR_CONTROL_PORT", "8443"))
DEVICE_NAME = os.getenv("UTM_FIREWALL_DEVICE_NAME", "UTM-AWS-SERVER")


def detect_ip():
    configured = os.getenv("UTM_FIREWALL_DEVICE_IP", "").strip()
    if configured:
        return configured
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("169.254.169.254", 80))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


DEVICE_IP = detect_ip()


def api(method, path, body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        SERVER_URL + path,
        data=data,
        method=method,
        headers={
            "X-Firewall-Agent-Token": TOKEN,
            "Content-Type": "application/json; charset=utf-8",
        },
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        payload = response.read()
        return json.loads(payload.decode("utf-8")) if payload else None


def run_iptables(*arguments, input_text=None, check=True):
    command = ["/usr/sbin/iptables", "--wait", *arguments]
    return subprocess.run(
        command,
        input=input_text,
        text=True,
        check=check,
        capture_output=True,
    )


def network(value):
    if not value:
        return None
    parsed = ipaddress.ip_network(value, strict=False)
    if parsed.version != 4:
        raise ValueError("현재 collector는 IPv4 iptables 정책만 지원합니다")
    return str(parsed)


def port_arguments(value, destination):
    if value is None:
        return []
    port = int(value)
    if not 0 <= port <= 65535:
        raise ValueError("Invalid port")
    return ["--dport" if destination else "--sport", str(port)]


def policy_rules(policy):
    protocol = str(policy.get("protocol") or "ANY").upper()
    if protocol not in {"ANY", "TCP", "UDP", "ICMP"}:
        raise ValueError("Invalid protocol")
    if policy.get("type") not in {"WHITELIST", "BLACKLIST"}:
        raise ValueError("Invalid policy type")
    if not re.fullmatch(r"FW-\d{3,9}", str(policy.get("id", ""))):
        raise ValueError("Invalid policy code")
    source_values = policy.get("sourceIps") or ([policy["sourceIp"]] if policy.get("sourceIp") else [])
    destination_values = policy.get("destinationIps") or ([policy["destinationIp"]] if policy.get("destinationIp") else [])
    source_ports = policy.get("sourcePortValues") or [policy.get("sourcePortFrom")]
    destination_ports = policy.get("destinationPortValues") or [policy.get("destinationPortFrom")]
    has_ports = any(value is not None for value in source_ports + destination_ports)
    if protocol == "ICMP" and has_ports:
        raise ValueError("ICMP policies cannot specify ports")
    protocols = [protocol.lower()] if protocol != "ANY" else (["tcp", "udp"] if has_ports else [None])
    action = "ACCEPT" if policy.get("type") == "WHITELIST" else "DROP"
    rules = []
    sources = [network(source) for source in source_values]
    destinations = [network(destination) for destination in destination_values]
    if (policy.get("managedBy") == "EDR" and action == "DROP"):
        if not 1 <= EDR_CONTROL_PORT <= 65535:
            raise ValueError("Invalid EDR control port")
        if not sources or any(source is None for source in sources):
            raise ValueError("EDR managed policy requires a source IP")
        # Keep the authenticated EDR control plane reachable while every other
        # packet from the isolated endpoint remains blocked by the next rule.
        for source in sources:
            rules.append(["-A", CHAIN, "-s", source, "-p", "tcp", "--dport",
                          str(EDR_CONTROL_PORT), "-j", "ACCEPT"])
    for item_protocol in protocols:
        for source_index, source in enumerate(sources or [None]):
            for destination_index, destination in enumerate(destinations or [None]):
                match = []
                if source:
                    match += ["-s", source]
                if destination:
                    match += ["-d", destination]
                if item_protocol:
                    match += ["-p", item_protocol]
                if item_protocol in {"tcp", "udp"}:
                    source_port = source_ports[min(source_index, len(source_ports) - 1)]
                    destination_port = destination_ports[min(destination_index, len(destination_ports) - 1)]
                    match += port_arguments(source_port, False)
                    match += port_arguments(destination_port, True)
                prefix = f"SYUUTM|{policy['id']}|{action}|"
                rules.append(["-A", CHAIN, *match, "-m", "limit", "--limit", "60/second",
                              "--limit-burst", "120", "-j", "LOG", "--log-prefix", prefix])
                rules.append(["-A", CHAIN, *match, "-j", action])
    return rules


def apply_policies(policies):
    # Refuse to label traffic ACCEPT on hosts with another filtering ruleset.
    # This collector is for the dedicated EC2 INPUT/ACCEPT deployment only.
    if HOOK != "INPUT":
        raise ValueError("This collector requires the dedicated INPUT deployment")
    existing = run_iptables("-S", HOOK).stdout.splitlines()
    if any(line not in {"-P INPUT ACCEPT", "-A INPUT -j SYU_UTM"} for line in existing):
        raise ValueError("Other INPUT rules detected; refusing to override their verdicts")
    rules = [["-A", CHAIN, "-i", "lo", "-j", "RETURN"],
             # Replies to connections this server opened (DNS, NTP, certificate renewal).
             # Inbound flows stay in the ORIGINAL direction, so policies still cut them.
             ["-A", CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED",
              "--ctdir", "REPLY", "-j", "ACCEPT"]]
    def accept(match, sample_log=False):
        if sample_log and NORMAL_LOGS_PER_SECOND > 0:
            rules.append(["-A", CHAIN, *match, "-m", "limit", "--limit",
                          f"{NORMAL_LOGS_PER_SECOND}/second", "--limit-burst",
                          str(NORMAL_LOG_BURST), "-j", "LOG", "--log-prefix",
                          "SYUUTM|NONE|ACCEPT|"])
        rules.append(["-A", CHAIN, *match, "-j", "ACCEPT"])
    # No built-in port exceptions: administrator policies decide every port,
    # including SSH (22), web (443) and ACME (80).
    for policy in policies:
        rules.extend(policy_rules(policy))
    # Evaluate policies before established connections so a newly activated
    # DROP rule also affects flows that were already open.
    accept(["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"])
    # Keep a small sample of unmatched normal traffic for the "all packets" view.
    accept([], sample_log=True)
    # Validate and commit the complete chain in one restore transaction. Never
    # flush the live chain then apply a partially valid policy set.
    lines = ["*filter", f":{CHAIN} - [0:0]", f"-F {CHAIN}"]
    # iptables-restore parses double quotes, not shell single-quote escaping.
    lines.extend(" ".join(json.dumps(part) for part in rule) for rule in rules)
    if "-A INPUT -j SYU_UTM" not in existing:
        lines.append(f"-I INPUT 1 -j {CHAIN}")
    payload = "\n".join([*lines, "COMMIT", ""])
    command = ["/usr/sbin/iptables-restore", "--wait", "5", "--noflush"]
    subprocess.run([*command, "--test"], input=payload, text=True, check=True, capture_output=True)
    subprocess.run(command, input=payload, text=True, check=True, capture_output=True)
    print(f"APPLIED policies={len(policies)} hook={HOOK}", flush=True)


def field(line, name):
    match = re.search(rf"(?:^|\s){name}=([^\s]+)", line)
    return match.group(1) if match else ""


def integer_field(line, name):
    value = field(line, name)
    return int(value) if value.isdigit() else None


def send_log(line):
    marker = re.search(r"SYUUTM\|([^|]+)\|(ACCEPT|DROP|REJECT)\|", line)
    if not marker:
        return
    protocol = field(line, "PROTO").upper()
    if protocol not in {"TCP", "UDP", "ICMP"}:
        protocol = "OTHER"
    event = {
        "deviceIp": DEVICE_IP,
        "policyCode": "" if marker.group(1) == "NONE" else marker.group(1),
        "protocol": protocol,
        "sourceIp": field(line, "SRC"),
        "sourcePort": integer_field(line, "SPT"),
        "destinationIp": field(line, "DST"),
        "destinationPort": integer_field(line, "DPT"),
        "action": marker.group(2),
        "rawLog": line[:4000],
    }
    if not event["sourceIp"] or not event["destinationIp"]:
        return
    try:
        api("POST", "/api/firewall/agent/events", event)
    except Exception as error:
        print(f"LOG_SEND_FAILED reason={error}", file=sys.stderr, flush=True)


def follow_kernel_log():
    while True:
        try:
            process = subprocess.Popen(
                ["/usr/bin/journalctl", "-k", "-f", "-n", "0", "-o", "cat"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            for line in process.stdout:
                if "SYUUTM|" in line:
                    send_log(line.strip())
        except Exception as error:
            print(f"LOG_READER_FAILED reason={error}", file=sys.stderr, flush=True)
        time.sleep(5)


def main():
    if not TOKEN:
        raise SystemExit("UTM_FIREWALL_AGENT_TOKEN is required")
    threading.Thread(target=follow_kernel_log, name="kernel-log", daemon=True).start()
    previous_digest = ""
    while True:
        try:
            api("POST", "/api/firewall/agent/heartbeat", {
                "deviceName": DEVICE_NAME,
                "deviceIp": DEVICE_IP,
            })
            policies = api("GET", "/api/firewall/agent/policies")
            digest = hashlib.sha256(json.dumps(policies, sort_keys=True).encode("utf-8")).hexdigest()
            if digest != previous_digest:
                apply_policies(policies)
                previous_digest = digest
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError,
                subprocess.CalledProcessError) as error:
            print(f"SYNC_FAILED reason={error}", file=sys.stderr, flush=True)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
