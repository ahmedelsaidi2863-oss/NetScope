#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <TARGET_CIDR> [PORT_PRESET]"
  echo "Example: $0 192.168.246.136/32 standard"
  exit 1
fi

TARGET="$1"
PORTS="${2:-standard}"

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

if [ ! -x ".venv/bin/python" ]; then
  echo "[!] .venv not found. Run ./scripts/setup_kali.sh first."
  exit 1
fi

echo "[*] Running full NetScope assessment on $TARGET (ports: $PORTS) with Nmap validation..."
sudo .venv/bin/python main.py scan "$TARGET" \
  --method AUTO \
  --ports "$PORTS" \
  --tcp-mode SYN \
  --validate-nmap \
  --formats json,csv,md,html,pdf,docx

echo "[*] Building Final Academic Report (Word & PDF)..."
.venv/bin/python tools/build_final_report.py

echo "[+] Done! Check results/reports/ for your HTML, Markdown, Word (.docx), and PDF outputs."
