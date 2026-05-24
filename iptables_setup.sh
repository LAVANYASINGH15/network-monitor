#!/bin/bash
# iptables_setup.sh — Configure firewall rules for monitoring
# Run with sudo: sudo bash iptables_setup.sh

echo "[*] Configuring IP Tables rules..."

# Flush existing rules
iptables -F 2>/dev/null && echo "  [OK] Flushed existing rules" || echo "  [SKIP] iptables flush (needs root)"

# Allow established connections
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null && \
    echo "  [OK] Allow established connections" || echo "  [SKIP] needs root"

# Allow loopback
iptables -A INPUT -i lo -j ACCEPT 2>/dev/null && \
    echo "  [OK] Allow loopback" || echo "  [SKIP] needs root"

# Allow SSH (port 22)
iptables -A INPUT -p tcp --dport 22 -j ACCEPT 2>/dev/null && \
    echo "  [OK] Allow SSH (port 22)" || echo "  [SKIP] needs root"

# Allow HTTP/HTTPS
iptables -A INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null && \
    echo "  [OK] Allow HTTP (port 80)" || echo "  [SKIP] needs root"
iptables -A INPUT -p tcp --dport 443 -j ACCEPT 2>/dev/null && \
    echo "  [OK] Allow HTTPS (port 443)" || echo "  [SKIP] needs root"

# LOG and DROP suspicious ports
for port in 4444 5555 6666 7777 8888 9999 31337 1337; do
    iptables -A INPUT -p tcp --dport $port -j LOG --log-prefix "SUSPICIOUS_PORT: " 2>/dev/null
    iptables -A INPUT -p tcp --dport $port -j DROP 2>/dev/null && \
        echo "  [OK] Block suspicious port $port" || echo "  [SKIP] needs root"
done

# List current rules
echo ""
echo "[*] Current IP Tables rules:"
iptables -L -n --line-numbers 2>/dev/null || echo "  [SKIP] Cannot list rules without root"

echo ""
echo "[*] Current routing table (ip route):"
ip route 2>/dev/null || echo "  [SKIP] ip route not available"

echo ""
echo "[*] Active connections (netstat):"
ss -tunap 2>/dev/null | head -10 || netstat -tun 2>/dev/null | head -10 || echo "  [SKIP] ss/netstat not available"

echo ""
echo "[DONE] IP Tables setup complete."
