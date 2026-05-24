# Network Traffic Monitor & Anomaly Detector

**Author:** Lavanya Singh | [GitHub](https://github.com/LAVANYASINGH15) | [LinkedIn](https://www.linkedin.com/in/lavanya-singh-923466283/)

A real-time network traffic analyzer built in Python. Captures TCP/UDP/ICMP packets, classifies traffic by protocol, detects anomalous port activity, configures IP Tables firewall rules, parses live routing tables, and generates automated alert reports.

---

## Features

- **Live packet capture** — captures inbound/outbound traffic using Scapy, classified by protocol (TCP, UDP, ICMP)
- **Anomaly detection** — flags suspicious ports, high packet rates, and unusual source IP volumes against configurable thresholds
- **IP Tables configuration** — shell script to configure firewall rules, block suspicious ports, and log traffic
- **Routing table parsing** — reads live routing table via `ip route` and active connections via `netstat`/`ss`
- **Automated report generation** — outputs JSON + human-readable `.txt` alert reports on threshold breach
- **Demo mode** — runs without root or Scapy for testing and demonstration

---

## Project Structure

```
network-monitor/
├── monitor.py           # Main packet capture and anomaly detection engine
├── iptables_setup.sh    # IP Tables firewall configuration script
├── deploy.sh            # One-command setup and launch script
├── config.json          # Configurable thresholds
├── requirements.txt     # Python dependencies
├── reports/             # Auto-generated alert reports (JSON + TXT)
└── README.md
```

---

## Quick Start

```bash
# Clone the repo
git clone https://github.com/LAVANYASINGH15/network-monitor.git
cd network-monitor

# One-command deploy (demo mode — no root needed)
bash deploy.sh --demo

# Live capture (requires root + Scapy)
pip install -r requirements.txt
sudo python3 monitor.py --interface eth0 --count 200

# Configure IP Tables firewall rules
sudo bash iptables_setup.sh
```

---

## Usage

```bash
python3 monitor.py [OPTIONS]

Options:
  --interface, -i    Network interface to capture on (default: eth0)
  --count, -c        Number of packets to capture (default: 100)
  --demo             Run in demo mode with simulated packets (no root needed)
  --config           Path to custom config file (default: config.json)
```

### Examples

```bash
# Demo mode (no root, no Scapy needed)
python3 monitor.py --demo

# Live capture on eth0, 500 packets
sudo python3 monitor.py --interface eth0 --count 500

# Custom config
sudo python3 monitor.py --interface wlan0 --config my_config.json
```

---

## Configuration

Edit `config.json` to customize detection thresholds:

```json
{
  "max_packets_per_second": 100,
  "suspicious_ports": [4444, 5555, 6666, 7777, 8888, 9999, 31337, 1337],
  "max_unique_ips_per_minute": 50,
  "max_failed_connections": 20
}
```

---

## Sample Output

```
╔══════════════════════════════════════════════╗
║   Network Traffic Monitor & Anomaly Detector ║
║   Author: Lavanya Singh                       ║
╚══════════════════════════════════════════════╝

[*] Parsing routing table (ip route)...
  [ROUTE] default via 192.168.1.1 dev eth0
  [ROUTE] 192.168.1.0/24 dev eth0 proto kernel

[PKT] 192.168.1.5        → 192.168.1.1        | Proto: TCP    | Port: 443
[PKT] 10.0.0.3           → 192.168.1.1        | Proto: UDP    | Port: 53
[ALERT] 2025-07-01 14:23:11 — Suspicious port: Packet to port 4444 from 10.0.0.5

============================================================
  CAPTURE SUMMARY
  Total Packets   : 200
  Total Alerts    : 3
  Protocol Breakdown:
    TCP        142
    UDP        48
    ICMP       10
```

---

## Report Generation

After each capture, reports are auto-saved to `reports/`:

```
reports/
├── report_20250701_142311.json   # Machine-readable full report
└── report_20250701_142311.txt    # Human-readable alert summary
```

---

## Technical Details

- **Packet capture:** Scapy `sniff()` with per-packet callback
- **Protocol classification:** IP header protocol field (1=ICMP, 6=TCP, 17=UDP)
- **Anomaly detection:** Threshold-based alerting on packet rate, port activity, and unique IP count
- **Firewall:** `iptables` rules via shell script — blocks suspicious ports, logs traffic
- **Network inspection:** `ip route` for routing table, `ss`/`netstat` for active connections
- **Reporting:** JSON + plaintext reports with timestamp, protocol breakdown, top IPs/ports, and full alert log

---

## Requirements

- Python 3.8+
- Scapy 2.5+ (for live capture only)
- Linux with `ip`, `ss`/`netstat` (for routing table parsing)
- Root/sudo (for live capture and IP Tables configuration)

---

## License

MIT License — free to use, modify, and distribute.
