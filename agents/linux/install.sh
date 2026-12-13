#!/usr/bin/env bash
# Install the infrawatch agent as a systemd timer.
#   sudo ./install.sh [--services "sshd nginx"]
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
cd "$(dirname "$0")"

SERVICES=""
if [[ "${1:-}" == "--services" ]]; then SERVICES="$2"; fi

install -m 0755 infrawatch-agent.sh /usr/local/bin/infrawatch-agent.sh
install -d -m 0755 /var/lib/infrawatch/reports
install -m 0644 infrawatch-agent.service /etc/systemd/system/infrawatch-agent.service
install -m 0644 infrawatch-agent.timer /etc/systemd/system/infrawatch-agent.timer

if [[ -n "$SERVICES" ]]; then
  sed -i "s|^Environment=INFRAWATCH_SERVICES=.*|Environment=INFRAWATCH_SERVICES=\"$SERVICES\"|" \
    /etc/systemd/system/infrawatch-agent.service
fi

systemctl daemon-reload
systemctl enable --now infrawatch-agent.timer
systemctl start infrawatch-agent.service
echo "installed - report: /var/lib/infrawatch/reports/$(hostname -s).json"
