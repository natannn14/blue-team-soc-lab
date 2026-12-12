#!/usr/bin/env bash
# Simulate failed SSH logins against YOUR OWN lab host only.
# Purpose: generate auth.log events so the Wazuh rule in detections/
# (5 failures / 5 minutes / same IP, MITRE T1110) can be validated.
#
# Usage:
#   ./scripts/simulate_ssh_failures.sh 192.168.1.60 labuser
#
# Safety guards:
#   - Refuses non-private, non-localhost targets.
#   - Requires typing LAB to confirm.
#   - Fixed small attempt count (6), no password guessing wordlist.
set -euo pipefail

TARGET="${1:-}"
LAB_USER="${2:-labuser}"
ATTEMPTS=6

if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <lab-ip> [lab-user]" >&2
  exit 2
fi

# Allow only localhost and RFC 1918 private addresses.
if ! [[ "$TARGET" =~ ^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]; then
  echo "Refusing: $TARGET is not a localhost/private lab address." >&2
  exit 2
fi

echo "This will make $ATTEMPTS failed SSH login attempts to $LAB_USER@$TARGET"
echo "Only continue if this is your own lab host."
read -r -p "Type LAB to confirm: " CONFIRM
if [[ "$CONFIRM" != "LAB" ]]; then
  echo "Aborted."
  exit 1
fi

for i in $(seq 1 "$ATTEMPTS"); do
  echo "[$(date -u +%H:%M:%S) UTC] Attempt $i/$ATTEMPTS"
  ssh -o BatchMode=yes -o ConnectTimeout=3 \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      "$LAB_USER@$TARGET" true 2>/dev/null || true
  sleep 2
done

echo "Done. Now check the Wazuh dashboard / auth.log and record the UTC timeline."
