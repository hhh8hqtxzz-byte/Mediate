#!/usr/bin/env bash
# One-shot installer for Mediate bot on a fresh Ubuntu VPS.
# Usage: bash install.sh
set -e

echo "=== Mediate bot installer ==="

# 1. Update system + install Python and tooling
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git curl

# 2. Create venv
python3 -m venv venv
source venv/bin/activate

# 3. Install Python deps
pip install --upgrade pip wheel
pip install -r requirements.txt

# 4. Install Playwright Chromium (needed for /login flow)
playwright install chromium
playwright install-deps chromium 2>/dev/null || sudo $(which playwright) install-deps chromium

echo ""
echo "=== Install complete ==="
echo ""
echo "Run the bot:"
echo "  source venv/bin/activate && python3 bot.py"
echo ""
echo "Run as systemd service:"
echo "  sudo cp mediate.service /etc/systemd/system/"
echo "  sudo systemctl daemon-reload"
echo "  sudo systemctl enable mediate"
echo "  sudo systemctl start mediate"
echo "  sudo journalctl -u mediate -f"
