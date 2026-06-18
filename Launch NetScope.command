#!/bin/bash
# NetScope — full-feature launcher.
#
# Runs the scanner under Terminal, which (unlike the self-signed NetScope.app)
# CAN hold macOS's "Local Network" permission on this macOS build. That permission
# is what lets the scanner read MAC addresses — and without MACs there are no
# vendors and no "possibly iPhone" device guesses.
#
# Double-click this file. The dashboard opens in your browser with everything:
# Wi-Fi bands + explainers, vendors, device guesses, and an internet speed test
# (shows your ISP, public IP and which Cloudflare server it tests against).
#
# First run only: macOS may ask "Terminal would like to find devices on your
# local network" — click ALLOW. (One time; it sticks for Terminal.)

clear
echo "  NetScope is starting…"
echo "  • Your browser will open with the network dashboard."
echo "  • If macOS asks to let Terminal find local devices, click Allow."
echo "  • Leave this window open while you use it; close it (or press Ctrl+C) to stop."
echo ""

SCRIPT="/Applications/NetScope.app/Contents/Resources/netscope.py"
[ -f "$SCRIPT" ] || SCRIPT="$(cd "$(dirname "$0")" && pwd)/netscope.py"

exec /usr/bin/python3 "$SCRIPT"
