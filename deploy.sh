#!/bin/bash
# deploy.sh — One-command setup and run
# Usage: bash deploy.sh [--demo] [--interface eth0] [--count 100]

set -e

echo "=============================================="
echo "  Network Traffic Monitor — Setup & Deploy"
echo "=============================================="

# Check Python
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] Python3 not found. Install it first."
    exit 1
fi

echo "[*] Python3 found: $(python3 --version)"

# Install dependencies
echo "[*] Installing dependencies..."
pip3 install scapy --break-system-packages --quiet 2>/dev/null || \
pip3 install scapy --quiet 2>/dev/null || \
echo "[WARN] Could not install scapy — use --demo mode"

# Create reports directory
mkdir -p reports
echo "[*] Reports directory ready."

# Parse args and run
ARGS="$@"
if [ -z "$ARGS" ]; then
    echo "[*] No args provided — running in demo mode."
    ARGS="--demo"
fi

echo "[*] Launching monitor..."
echo "=============================================="
python3 monitor.py $ARGS
