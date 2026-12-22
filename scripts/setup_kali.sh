#!/usr/bin/env bash
set -euo pipefail

echo "[*] NetScope Kali Linux Environment Setup"
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

NEED_APT=0
command -v nmap >/dev/null 2>&1 || NEED_APT=1
if ! python3 -m virtualenv --version >/dev/null 2>&1 && ! python3 -m venv --help >/dev/null 2>&1; then
  NEED_APT=1
fi

if [ "$NEED_APT" -eq 1 ] && command -v apt-get >/dev/null 2>&1; then
  echo "[*] Installing missing system packages (python3-venv, nmap, libxcb-cursor0)..."
  sudo apt-get update -o Acquire::ForceIPv4=true -y || echo "[!] apt-get update had warnings; continuing..."
  sudo apt-get install -o Acquire::ForceIPv4=true -y python3.11-venv python3-venv python3-pip nmap libxcb-cursor0 || true
fi

# Recreate venv if copied from another host or missing python3
if [ ! -x ".venv/bin/python" ] || ! .venv/bin/python --version >/dev/null 2>&1; then
  echo "[*] Creating fresh Python virtual environment in .venv..."
  rm -rf .venv
  if python3 -m virtualenv --version >/dev/null 2>&1; then
    python3 -m virtualenv .venv
  else
    python3 -m venv .venv
  fi
fi

echo "[*] Installing Python dependencies from requirements.txt..."
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

echo "[*] Verifying NetScope environment and running pytest suite..."
.venv/bin/python main.py env
.venv/bin/python -m pytest -v

echo "[+] Setup complete! Run GUI with: .venv/bin/python main.py"
