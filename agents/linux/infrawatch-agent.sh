#!/usr/bin/env bash
# infrawatch Linux health agent
#
# Collects disk, memory, CPU, service, update and security data and writes a
# JSON report that `infrawatch health` evaluates. Dependency-free: bash,
# coreutils, awk and (optionally) systemd/journald, apt or dnf.
#
# Usage:
#   infrawatch-agent.sh [-o OUTPUT_DIR] [-s "sshd nginx"] [-x MOUNT_REGEX] [--no-updates]
#
# Without -o the JSON is printed to stdout. With -o the file
# OUTPUT_DIR/<hostname>.json is written atomically (tmp file + mv), so a
# collector never reads a half-written report.

set -euo pipefail

OUTPUT_DIR=""
SERVICES="${INFRAWATCH_SERVICES:-}"
EXCLUDE_MOUNTS="${INFRAWATCH_EXCLUDE_MOUNTS:-^/(snap|run|boot/efi)(/|$)}"
CHECK_UPDATES=1

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--output)    OUTPUT_DIR="$2"; shift 2 ;;
    -s|--services)  SERVICES="$2"; shift 2 ;;
    -x|--exclude)   EXCLUDE_MOUNTS="$2"; shift 2 ;;
    --no-updates)   CHECK_UPDATES=0; shift ;;
    -h|--help)      usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 3 ;;
  esac
done

have() { command -v "$1" >/dev/null 2>&1; }

json_escape() {
  local s=${1//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\t'/\\t}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/}
  printf '%s' "$s"
}

# ---------------------------------------------------------------- system
HOSTNAME_FQ=$(hostname -f 2>/dev/null || hostname)
OS_VERSION="unknown"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  OS_VERSION=$(. /etc/os-release && echo "${PRETTY_NAME:-$NAME}")
fi
KERNEL=$(uname -r)
UPTIME=$(awk '{printf "%d", $1}' /proc/uptime)
COLLECTED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# CPU: 1-minute load average relative to core count, as percent
CORES=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
CPU_LOAD=$(awk -v c="$CORES" '{printf "%.1f", ($1 / c) * 100}' /proc/loadavg)

# Memory: MemAvailable is what the kernel considers really usable
read -r MEM_TOTAL_MB MEM_USED_PCT < <(awk '
  /^MemTotal:/     {t=$2}
  /^MemAvailable:/ {a=$2}
  END {printf "%d %.1f\n", t/1024, (t>0 ? (t-a)*100/t : 0)}' /proc/meminfo)

# ---------------------------------------------------------------- disks
DISKS_JSON=""
while read -r _ size used _ _ mount; do
  [[ -z "$size" || "$size" == 0 ]] && continue
  [[ -n "$EXCLUDE_MOUNTS" && "$mount" =~ $EXCLUDE_MOUNTS ]] && continue
  pct=$(awk -v u="$used" -v s="$size" 'BEGIN{printf "%.1f", u*100/s}')
  gb=$(awk -v s="$size" 'BEGIN{printf "%.1f", s/1048576}')
  DISKS_JSON+="${DISKS_JSON:+,}{\"mount\":\"$(json_escape "$mount")\",\"total_gb\":$gb,\"used_percent\":$pct}"
done < <(df -P -k -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null | tail -n +2)

# ---------------------------------------------------------------- services
SERVICES_JSON=""
for svc in $SERVICES; do
  if have systemctl; then
    state=$(systemctl is-active "$svc" 2>/dev/null || true)
  else
    state=$(pgrep -x "$svc" >/dev/null 2>&1 && echo running || echo stopped)
  fi
  [[ "$state" == "active" ]] && state="running"
  SERVICES_JSON+="${SERVICES_JSON:+,}{\"name\":\"$(json_escape "$svc")\",\"state\":\"$(json_escape "${state:-unknown}")\"}"
done

# ---------------------------------------------------------------- updates
PENDING_UPDATES=-1
if [[ $CHECK_UPDATES -eq 1 ]]; then
  if have apt-get; then
    PENDING_UPDATES=$(apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep -c '^Inst ' || true)
  elif have dnf; then
    # exit code 100 = updates available
    PENDING_UPDATES=$( (dnf -q check-update 2>/dev/null || true) | awk 'NF==3 && $1 ~ /\./' | wc -l)
  elif have zypper; then
    PENDING_UPDATES=$(zypper -q lu 2>/dev/null | grep -c '^v ' || true)
  fi
fi

REBOOT_REQUIRED=false
if [[ -f /var/run/reboot-required ]]; then
  REBOOT_REQUIRED=true
elif have needs-restarting && ! needs-restarting -r >/dev/null 2>&1; then
  REBOOT_REQUIRED=true
fi

# ---------------------------------------------------------------- logs
FAILED_LOGINS=-1
ERRORS=-1
if have journalctl; then
  FAILED_LOGINS=$(journalctl -q --no-pager --since "24 hours ago" -t sshd -t sshd-session 2>/dev/null \
    | grep -cE 'Failed password|Invalid user|authentication failure' || true)
  ERRORS=$(journalctl -q --no-pager --since "24 hours ago" -p err 2>/dev/null | wc -l)
elif [[ -r /var/log/auth.log ]]; then
  FAILED_LOGINS=$(grep -cE 'Failed password|Invalid user' /var/log/auth.log || true)
fi

# ---------------------------------------------------------------- output
JSON=$(cat <<EOF
{
  "hostname": "$(json_escape "$HOSTNAME_FQ")",
  "os": "linux",
  "os_version": "$(json_escape "$OS_VERSION")",
  "kernel": "$(json_escape "$KERNEL")",
  "collected_at": "$COLLECTED_AT",
  "uptime_seconds": $UPTIME,
  "cpu_load_percent": $CPU_LOAD,
  "memory": {"total_mb": $MEM_TOTAL_MB, "used_percent": $MEM_USED_PCT},
  "disks": [$DISKS_JSON],
  "services": [$SERVICES_JSON],
  "pending_updates": $PENDING_UPDATES,
  "reboot_required": $REBOOT_REQUIRED,
  "failed_logins_24h": $FAILED_LOGINS,
  "errors_24h": $ERRORS,
  "agent": "infrawatch-agent.sh 0.1.0"
}
EOF
)

if [[ -n "$OUTPUT_DIR" ]]; then
  mkdir -p "$OUTPUT_DIR"
  target="$OUTPUT_DIR/$(hostname -s 2>/dev/null || hostname).json"
  tmp=$(mktemp "$OUTPUT_DIR/.infrawatch.XXXXXX")
  printf '%s\n' "$JSON" > "$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$target"
  echo "report written to $target" >&2
else
  printf '%s\n' "$JSON"
fi
