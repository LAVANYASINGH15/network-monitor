#!/usr/bin/env python3
"""
Network Traffic Monitor & Anomaly Detector
Author: Lavanya Singh
Description: Real-time packet capture, protocol classification, anomaly detection, and alert reporting.
"""

import argparse
import datetime
import json
import os
import subprocess
import sys
import time
from collections import defaultdict

# ── Thresholds (configurable via config.json) ──────────────────────────────────
DEFAULT_THRESHOLDS = {
    "max_packets_per_second": 100,
    "suspicious_ports": [4444, 5555, 6666, 7777, 8888, 9999, 31337, 1337],
    "max_unique_ips_per_minute": 50,
    "max_failed_connections": 20,
}

# ── Protocol map ───────────────────────────────────────────────────────────────
PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP"}

# ── Stats store ───────────────────────────────────────────────────────────────
stats = {
    "total_packets": 0,
    "by_protocol": defaultdict(int),
    "by_src_ip": defaultdict(int),
    "by_dst_port": defaultdict(int),
    "alerts": [],
    "start_time": datetime.datetime.now().isoformat(),
}


def load_config(path="config.json"):
    if os.path.exists(path):
        with open(path) as f:
            return {**DEFAULT_THRESHOLDS, **json.load(f)}
    return DEFAULT_THRESHOLDS


def flag_alert(reason, detail):
    alert = {
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "reason": reason,
        "detail": detail,
    }
    stats["alerts"].append(alert)
    print(f"\033[91m[ALERT] {alert['time']} — {reason}: {detail}\033[0m")


def check_thresholds(pkt_rate, thresholds):
    if pkt_rate > thresholds["max_packets_per_second"]:
        flag_alert("High packet rate", f"{pkt_rate:.1f} pkt/s exceeds threshold of {thresholds['max_packets_per_second']}")

    unique_ips = len(stats["by_src_ip"])
    if unique_ips > thresholds["max_unique_ips_per_minute"]:
        flag_alert("Too many unique source IPs", f"{unique_ips} unique IPs detected")

    for port, count in stats["by_dst_port"].items():
        if int(port) in thresholds["suspicious_ports"]:
            flag_alert("Suspicious port activity", f"Port {port} — {count} packets")


def process_packet(pkt, thresholds):
    """Parse a single scapy packet and update stats."""
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP

        stats["total_packets"] += 1

        if IP in pkt:
            proto_num = pkt[IP].proto
            proto = PROTO_MAP.get(proto_num, f"OTHER({proto_num})")
            stats["by_protocol"][proto] += 1
            stats["by_src_ip"][pkt[IP].src] += 1

            dst_port = None
            if TCP in pkt:
                dst_port = pkt[TCP].dport
            elif UDP in pkt:
                dst_port = pkt[UDP].dport

            if dst_port:
                stats["by_dst_port"][str(dst_port)] += 1
                if dst_port in thresholds["suspicious_ports"]:
                    flag_alert("Suspicious port", f"Packet to port {dst_port} from {pkt[IP].src}")

            print(
                f"\033[92m[PKT]\033[0m {pkt[IP].src:<18} → {pkt[IP].dst:<18} | "
                f"Proto: {proto:<6} | Port: {dst_port or 'N/A'}"
            )
    except Exception:
        pass


def capture_live(interface, count, thresholds):
    """Live capture using Scapy."""
    try:
        from scapy.all import sniff
    except ImportError:
        print("[ERROR] Scapy not installed. Run: pip install scapy")
        sys.exit(1)

    print(f"\n\033[94m[*] Starting live capture on '{interface}' — {count} packets\033[0m\n")
    t_start = time.time()

    sniff(
        iface=interface,
        count=count,
        prn=lambda p: process_packet(p, thresholds),
        store=False,
    )

    elapsed = time.time() - t_start
    pkt_rate = stats["total_packets"] / max(elapsed, 1)
    check_thresholds(pkt_rate, thresholds)


def capture_demo(thresholds):
    """Demo mode — simulates packets without root/Scapy."""
    import random

    print("\n\033[94m[*] Running in DEMO mode (simulated packets)\033[0m\n")

    protos = ["TCP", "UDP", "ICMP"]
    src_ips = [f"192.168.1.{i}" for i in range(1, 20)] + ["10.0.0.5", "172.16.0.3"]
    ports = [80, 443, 22, 53, 8080, 4444, 3306, 5432, 6666, 8888]

    for i in range(200):
        proto = random.choice(protos)
        src = random.choice(src_ips)
        dst_port = random.choice(ports)

        stats["total_packets"] += 1
        stats["by_protocol"][proto] += 1
        stats["by_src_ip"][src] += 1
        stats["by_dst_port"][str(dst_port)] += 1

        print(
            f"\033[92m[PKT]\033[0m {src:<18} → 192.168.1.1        | "
            f"Proto: {proto:<6} | Port: {dst_port}"
        )

        if dst_port in thresholds["suspicious_ports"]:
            flag_alert("Suspicious port", f"Packet to port {dst_port} from {src}")

        time.sleep(0.02)

    pkt_rate = stats["total_packets"] / 4.0
    check_thresholds(pkt_rate, thresholds)


def get_routing_table():
    """Parse live routing table via ip route."""
    print("\n\033[94m[*] Parsing routing table (ip route)...\033[0m")
    try:
        result = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=5)
        lines = result.stdout.strip().split("\n")
        routes = []
        for line in lines:
            if line.strip():
                routes.append(line.strip())
                print(f"  \033[96m[ROUTE]\033[0m {line.strip()}")
        return routes
    except FileNotFoundError:
        print("  [SKIP] 'ip route' not available on this OS.")
        return []
    except Exception as e:
        print(f"  [SKIP] Could not read routing table: {e}")
        return []


def get_active_connections():
    """Parse active connections via netstat or ss."""
    print("\n\033[94m[*] Parsing active connections (netstat/ss)...\033[0m")
    try:
        result = subprocess.run(
            ["ss", "-tunap"], capture_output=True, text=True, timeout=5
        )
        lines = result.stdout.strip().split("\n")
        connections = []
        for line in lines[1:11]:  # show top 10
            if line.strip():
                connections.append(line.strip())
                print(f"  \033[96m[CONN]\033[0m {line.strip()}")
        return connections
    except Exception:
        try:
            result = subprocess.run(
                ["netstat", "-tun"], capture_output=True, text=True, timeout=5
            )
            lines = result.stdout.strip().split("\n")
            for line in lines[2:12]:
                print(f"  \033[96m[CONN]\033[0m {line.strip()}")
            return lines
        except Exception as e:
            print(f"  [SKIP] Could not read connections: {e}")
            return []


def generate_report(thresholds, routes, connections):
    """Generate JSON + human-readable alert report."""
    report = {
        "generated_at": datetime.datetime.now().isoformat(),
        "summary": {
            "total_packets": stats["total_packets"],
            "total_alerts": len(stats["alerts"]),
            "protocols": dict(stats["by_protocol"]),
            "top_src_ips": dict(
                sorted(stats["by_src_ip"].items(), key=lambda x: x[1], reverse=True)[:10]
            ),
            "top_dst_ports": dict(
                sorted(stats["by_dst_port"].items(), key=lambda x: x[1], reverse=True)[:10]
            ),
        },
        "alerts": stats["alerts"],
        "routing_table": routes,
        "active_connections": connections[:10],
        "thresholds_used": thresholds,
    }

    os.makedirs("reports", exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = f"reports/report_{ts}.json"
    txt_path = f"reports/report_{ts}.txt"

    with open(json_path, "w") as f:
        json.dump(report, f, indent=2)

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write("   NETWORK TRAFFIC MONITOR — ALERT REPORT\n")
        f.write("=" * 60 + "\n")
        f.write(f"Generated : {report['generated_at']}\n")
        f.write(f"Total Packets Captured : {stats['total_packets']}\n")
        f.write(f"Total Alerts Triggered : {len(stats['alerts'])}\n\n")

        f.write("PROTOCOL BREAKDOWN\n" + "-" * 30 + "\n")
        for proto, count in report["summary"]["protocols"].items():
            f.write(f"  {proto:<10} {count} packets\n")

        f.write("\nTOP SOURCE IPs\n" + "-" * 30 + "\n")
        for ip, count in report["summary"]["top_src_ips"].items():
            f.write(f"  {ip:<20} {count} packets\n")

        f.write("\nTOP DESTINATION PORTS\n" + "-" * 30 + "\n")
        for port, count in report["summary"]["top_dst_ports"].items():
            suspicious = " !! SUSPICIOUS" if int(port) in thresholds["suspicious_ports"] else ""
            f.write(f"  Port {port:<8} {count} packets{suspicious}\n")

        f.write("\nALERTS\n" + "-" * 30 + "\n")
        if stats["alerts"]:
            for a in stats["alerts"]:
                f.write(f"  [{a['time']}] {a['reason']}: {a['detail']}\n")
        else:
            f.write("  No alerts triggered.\n")

        f.write("\nROUTING TABLE\n" + "-" * 30 + "\n")
        for r in routes:
            f.write(f"  {r}\n")

    print(f"\n\033[93m[REPORT]\033[0m Saved → {json_path}")
    print(f"\033[93m[REPORT]\033[0m Saved → {txt_path}")
    return json_path, txt_path


def print_summary():
    print("\n" + "=" * 60)
    print("  CAPTURE SUMMARY")
    print("=" * 60)
    print(f"  Total Packets   : {stats['total_packets']}")
    print(f"  Total Alerts    : {len(stats['alerts'])}")
    print("\n  Protocol Breakdown:")
    for proto, count in stats["by_protocol"].items():
        print(f"    {proto:<10} {count}")
    print("\n  Top 5 Source IPs:")
    top_ips = sorted(stats["by_src_ip"].items(), key=lambda x: x[1], reverse=True)[:5]
    for ip, count in top_ips:
        print(f"    {ip:<20} {count} packets")
    print("\n  Top 5 Destination Ports:")
    top_ports = sorted(stats["by_dst_port"].items(), key=lambda x: x[1], reverse=True)[:5]
    for port, count in top_ports:
        print(f"    Port {port:<8} {count} packets")
    if stats["alerts"]:
        print(f"\n  \033[91mALERTS ({len(stats['alerts'])}):\033[0m")
        for a in stats["alerts"]:
            print(f"    [{a['time']}] {a['reason']}: {a['detail']}")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="Network Traffic Monitor & Anomaly Detector")
    parser.add_argument("--interface", "-i", default="eth0", help="Network interface (default: eth0)")
    parser.add_argument("--count", "-c", type=int, default=100, help="Packets to capture (default: 100)")
    parser.add_argument("--demo", action="store_true", help="Run in demo mode (no root/Scapy needed)")
    parser.add_argument("--config", default="config.json", help="Path to config file")
    args = parser.parse_args()

    print("\033[94m")
    print("╔══════════════════════════════════════════════╗")
    print("║   Network Traffic Monitor & Anomaly Detector ║")
    print("║   Author: Lavanya Singh                       ║")
    print("╚══════════════════════════════════════════════╝")
    print("\033[0m")

    thresholds = load_config(args.config)
    print(f"[*] Thresholds loaded: {thresholds['max_packets_per_second']} pkt/s max, "
          f"{len(thresholds['suspicious_ports'])} suspicious ports watched")

    routes = get_routing_table()
    connections = get_active_connections()

    if args.demo:
        capture_demo(thresholds)
    else:
        if os.geteuid() != 0:
            print("\n[ERROR] Live capture requires root. Run with sudo, or use --demo flag.")
            sys.exit(1)
        capture_live(args.interface, args.count, thresholds)

    print_summary()
    generate_report(thresholds, routes, connections)


if __name__ == "__main__":
    main()
