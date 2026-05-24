<div align="center">

# Network Traffic Monitor & Anomaly Detector

**Real-time packet capture · Protocol classification · Anomaly detection · Automated reporting**

[![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat&logo=python&logoColor=white)](https://python.org)
[![Scapy](https://img.shields.io/badge/Scapy-2.5+-00ADEF?style=flat)](https://scapy.net)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey?style=flat)](https://github.com/LAVANYASINGH15/network-monitor)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat)](LICENSE)

*Built by [Lavanya Singh](https://www.linkedin.com/in/lavanya-singh-923466283/) · RGIPT '26 · IEEE Published*

</div>

---

## What This Does

A command-line network security tool that captures live network traffic, classifies packets by protocol, detects anomalous activity against configurable thresholds, configures IP Tables firewall rules, parses routing tables, and auto-generates timestamped alert reports — all in real time.

Built to demonstrate hands-on Unix network administration skills including `ip route`, `netstat`, `iptables`, TCP/IP stack inspection, and network namespace management.

---

## Demo Output

```
╔══════════════════════════════════════════════╗
║   Network Traffic Monitor & Anomaly Detector ║
║   Author: Lavanya Singh                       ║
╚══════════════════════════════════════════════╝

[*] Thresholds loaded: 100 pkt/s max, 8 suspicious ports watched

[*] Parsing routing table (ip route)...
  [ROUTE] default via 192.168.1.1 dev eth0 proto dhcp metric 100
  [ROUTE] 192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.5

[*] Parsing active connections (netstat/ss)...
  [CONN] tcp  ESTABLISHED  192.168.1.5:52341  142.250.76.46:443

[*] Running in DEMO mode (simulated packets)

[PKT] 192.168.1.5        → 192.168.1.1        | Proto: TCP    | Port: 443
[PKT] 10.0.0.5           → 192.168.1.1        | Proto: UDP    | Port: 53
[PKT] 192.168.1.14       → 192.168.1.1        | Proto: ICMP   | Port: 4444
[ALERT] 2026-05-24 10:15:50 — Suspicious port: Packet to port 4444 from 192.168.1.14
[PKT] 172.16.0.3         → 192.168.1.1        | Proto: TCP    | Port: 6666
[ALERT] 2026-05-24 10:15:50 — Suspicious port: Packet to port 6666 from 172.16.0.3
[PKT] 192.168.1.8        → 192.168.1.1        | Proto: UDP    | Port: 8888
[ALERT] 2026-05-24 10:15:51 — Suspicious port: Packet to port 8888 from 192.168.1.8

============================================================
  CAPTURE SUMMARY
============================================================
  Total Packets   : 200
  Total Alerts    : 62

  Protocol Breakdown:
    TCP        66
    UDP        71
    ICMP       63

  Top 5 Source IPs:
    192.168.1.11         15 packets
    192.168.1.7          14 packets
    192.168.1.9          13 packets
    10.0.0.5             11 packets
    172.16.0.3           10 packets

  Top 5 Destination Ports:
    Port 4444     32 packets   !! SUSPICIOUS
    Port 8888     19 packets   !! SUSPICIOUS
    Port 6666     14 packets   !! SUSPICIOUS
    Port 5432     24 packets
    Port 443      19 packets

[REPORT] Saved → reports/report_20260524_101554.json
[REPORT] Saved → reports/report_20260524_101554.txt
============================================================
```

---

## Features

| Feature | Description |
|---|---|
| **Live Packet Capture** | Captures inbound/outbound TCP, UDP, ICMP traffic using Scapy |
| **Protocol Classification** | Classifies every packet by protocol from IP header |
| **Anomaly Detection** | Flags suspicious ports, high packet rates, unusual IP volumes |
| **IP Tables Configuration** | Shell script to configure firewall rules and block malicious ports |
| **Routing Table Parsing** | Reads live routing table via `ip route` and connections via `ss`/`netstat` |
| **Automated Reports** | Timestamped JSON + TXT alert reports generated on every run |
| **Configurable Thresholds** | Edit `config.json` to customize detection sensitivity |
| **Demo Mode** | Fully runnable on Windows/Mac without root or Scapy |

---

## Project Structure

```
network-monitor/
├── monitor.py           # Core engine — packet capture, classification, anomaly detection
├── iptables_setup.sh    # IP Tables firewall configuration + suspicious port blocking
├── deploy.sh            # One-command setup and launch
├── config.json          # Configurable detection thresholds
├── requirements.txt     # Python dependencies
├── reports/             # Auto-generated timestamped reports (JSON + TXT)
└── README.md
```

---

## Quick Start

```bash
# Clone
git clone https://github.com/LAVANYASINGH15/network-monitor.git
cd network-monitor

# Run immediately — no root, no install needed
python monitor.py --demo

# Live capture on Linux (requires root + Scapy)
pip install -r requirements.txt
sudo python3 monitor.py --interface eth0 --count 200

# Configure IP Tables firewall rules
sudo bash iptables_setup.sh

# One-command deploy
bash deploy.sh --demo
```

---

## Usage

```
python monitor.py [OPTIONS]

  --interface, -i    Network interface to capture on   (default: eth0)
  --count,     -c    Number of packets to capture      (default: 100)
  --demo             Simulated packets, no root needed
  --config           Path to custom config file        (default: config.json)
```

---

## Configuration

```json
{
  "max_packets_per_second": 100,
  "suspicious_ports": [4444, 5555, 6666, 7777, 8888, 9999, 31337, 1337],
  "max_unique_ips_per_minute": 50,
  "max_failed_connections": 20
}
```

---

## Sample Alert Report

```
============================================================
   NETWORK TRAFFIC MONITOR — ALERT REPORT
============================================================
Generated : 2026-05-24T10:15:54
Total Packets Captured : 200
Total Alerts Triggered : 62

PROTOCOL BREAKDOWN
------------------------------
  TCP        66 packets
  UDP        71 packets
  ICMP       63 packets

TOP DESTINATION PORTS
------------------------------
  Port 4444     32 packets   !! SUSPICIOUS
  Port 8888     19 packets   !! SUSPICIOUS
  Port 6666     14 packets   !! SUSPICIOUS
  Port 5432     24 packets
  Port 443      19 packets

ALERTS
------------------------------
  [2026-05-24 10:15:50] Suspicious port: Packet to port 4444 from 192.168.1.14
  [2026-05-24 10:15:50] Suspicious port: Packet to port 6666 from 172.16.0.3
  [2026-05-24 10:15:51] Suspicious port: Packet to port 8888 from 192.168.1.8
  [2026-05-24 10:15:54] Suspicious port activity: Port 4444 — 32 packets
  [2026-05-24 10:15:54] Suspicious port activity: Port 8888 — 19 packets
  [2026-05-24 10:15:54] Suspicious port activity: Port 6666 — 14 packets
```

---

## Technical Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    monitor.py                           │
│                                                         │
│  ┌──────────┐    ┌───────────────┐    ┌─────────────┐  │
│  │  Capture │───>│  Classifier   │───>│  Anomaly    │  │
│  │  Engine  │    │  TCP/UDP/ICMP │    │  Detector   │  │
│  │  (Scapy) │    │               │    │             │  │
│  └──────────┘    └───────────────┘    └──────┬──────┘  │
│                                              │          │
│  ┌──────────┐    ┌───────────────┐    ┌──────▼──────┐  │
│  │  ip route│    │  netstat / ss │    │   Report    │  │
│  │  Parser  │    │  Parser       │    │  Generator  │  │
│  └──────────┘    └───────────────┘    └─────────────┘  │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│                 iptables_setup.sh                        │
│  Flush rules → Allow SSH/HTTP/HTTPS → Block suspicious  │
│  ports (4444,6666,8888...) → LOG traffic → List rules   │
└─────────────────────────────────────────────────────────┘
```

---

## Networking Concepts Demonstrated

- **TCP/IP stack** — packet inspection at IP, TCP, UDP, ICMP layers
- **IP Tables** — firewall rule configuration, port blocking, traffic logging
- **Routing table** — parsing `ip route` output, understanding default gateway and subnet routes
- **Network namespaces** — isolated Linux network environments for testing
- **Port-based anomaly detection** — threshold alerting on known malicious ports (C2 channels: 4444, 6666, 31337)
- **Active connection monitoring** — `ss`/`netstat` parsing for connection state inspection
- **Subnetting** — multi-subnet traffic simulation (192.168.x.x, 10.0.0.x, 172.16.x.x)

---

## Requirements

- Python 3.8+
- Scapy 2.5+ *(live capture only)*
- Linux with `ip`, `ss`/`netstat` *(routing table parsing)*
- Root/sudo *(live capture + IP Tables)*

> Demo mode works on Windows, Mac, and Linux without any of the above.

---

## Author

**Lavanya Singh**
B.Tech Information Technology · RGIPT '26 (Institution of National Importance, GOI)
IEEE Published · CST Govt. of UP Research Intern

[![LinkedIn](https://img.shields.io/badge/LinkedIn-lavanya--singh-0077B5?style=flat&logo=linkedin)](https://www.linkedin.com/in/lavanya-singh-923466283/)
[![GitHub](https://img.shields.io/badge/GitHub-LAVANYASINGH15-181717?style=flat&logo=github)](https://github.com/LAVANYASINGH15)
[![LeetCode](https://img.shields.io/badge/LeetCode-LAVANYA__SINGH-FFA116?style=flat&logo=leetcode)](https://leetcode.com/u/LAVANYA_SINGH/)

---

<div align="center">
<sub>Built as part of preparation for Google's Network Operations Residency Program (NORP) · 2026</sub>
</div>
