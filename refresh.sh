#!/bin/bash
# Refresh both subscriptions and push to the fork. Run by cron every 6h.
# v1: official build_clash.py JP8+KR8 (kept for compatibility).
# v2: build_v2.py TCP-first JP20+KR6 (user-facing default since 2026-12-13).
set -e
cd ~/workspace/vpngate-auto-sub
curl -s --max-time 60 http://www.vpngate.net/api/iphone/ -o /tmp/vpngate.csv
python3 scripts/build_clash.py --country JP,KR --csv /tmp/vpngate.csv --out vpngate-jp-kr.yaml --no-ur >/tmp/vpngate-build.log 2>&1
python3 scripts/build_v2.py --csv /tmp/vpngate.csv --out vpngate-jp-v2.yaml >>/tmp/vpngate-build.log 2>&1
git add vpngate-jp-kr.yaml vpngate-jp-v2.yaml
if git diff --cached --quiet; then echo "no change"; exit 0; fi
git commit -q -m "refresh vpngate subscriptions $(date -u +%FT%TZ)"
git push -q origin main
echo "refreshed and pushed"
