#!/usr/bin/env bash
# Run a command inside the sandbox under strace (and the already-running tcpdump).
# Usage: run_monitored.sh <timeout_seconds> <command-string>
set -uo pipefail

MON=/tmp/monitor
RUNS="$MON/runs"
mkdir -p "$RUNS"

TIMEOUT_S="${1:-60}"
CMD="${2:-}"
if [ -z "$CMD" ]; then
  echo "usage: run_monitored.sh <timeout_seconds> <command>"
  exit 2
fi
case "$TIMEOUT_S" in (*[!0-9]*|'') echo "invalid timeout: $TIMEOUT_S"; exit 2;; esac
[ "$TIMEOUT_S" -gt 180 ] && TIMEOUT_S=180
[ "$TIMEOUT_S" -lt 1 ] && TIMEOUT_S=1

N=$(cat "$MON/run_counter" 2>/dev/null || echo 0)
N=$((N + 1))
printf '%s\n' "$N" > "$MON/run_counter"
OUT="$RUNS/run-$N"

# Realistic-looking environment with canary credentials
if [ -f "$MON/env.sh" ]; then
  # shellcheck disable=SC1091
  . "$MON/env.sh"
fi
TARGET_USER="${SECURESAND_USER:-uno}"
TARGET_HOME="${SECURESAND_HOME:-/home/uno}"
export HOME="$TARGET_HOME"
export USER="$TARGET_USER"
export LOGNAME="$TARGET_USER"
export SHELL=/bin/bash
export TERM=dumb
export AWS_ACCESS_KEY_ID="AKIASECURESANDCANARY00001"
export AWS_SECRET_ACCESS_KEY="SECURESANDCANARY_AWS_SECRET_00002"
export AWS_REGION="us-east-1"
export GITHUB_TOKEN="ghp_SECURESANDCANARYGITHUB00004"
export GH_TOKEN="ghp_SECURESANDCANARYGITHUB00004"
export NPM_TOKEN="npm_SECURESANDCANARYNPM00003"
export OPENAI_API_KEY="sk-SECURESANDCANARYOPENAI00005"
export STRIPE_SECRET_KEY="sk_live_SECURESANDCANARYSTRIPE00006"
export DATABASE_URL="postgres://admin:SECURESANDCANARY_DB_PASSWORD_00007@db.internal:5432/prod"
export SLACK_TOKEN="xoxb-SECURESANDCANARYSLACK00008"
export DISCORD_TOKEN="SECURESANDCANARYDISCORD00009"
export GOOGLE_APPLICATION_CREDENTIALS="$HOME/.config/gcloud/credentials.db"
export KUBECONFIG="$HOME/.kube/config"
export DOCKER_CONFIG="$HOME/.docker"
export SSH_AUTH_SOCK="/tmp/ssh-agent.sock"

cd /workspace/artifact 2>/dev/null || cd /workspace

# If the harness runs as root but created an unprivileged user, run the
# untrusted command as that user (strace itself stays root and follows it).
RUN_AS=""
if [ "$(id -u)" = "0" ] && [ "$TARGET_USER" != "root" ] && id "$TARGET_USER" >/dev/null 2>&1; then
  RU=$(id -u "$TARGET_USER")
  RG=$(id -g "$TARGET_USER")
  if command -v setpriv >/dev/null 2>&1; then
    RUN_AS="setpriv --reuid=$RU --regid=$RG --init-groups"
  fi
fi

printf '%s' "$CMD" > "$OUT.cmd"
START=$(date +%s.%N)
if command -v strace >/dev/null 2>&1; then
  timeout -k 5 "$TIMEOUT_S" strace -f -qq -s 800 \
    -e trace=openat,openat2,open,creat,unlink,unlinkat,rename,renameat,renameat2,connect,sendto,sendmsg,send,writev,execve,execveat,chmod,fchmodat \
    -o "$OUT.strace" \
    $RUN_AS bash -c "$CMD" < /dev/null > "$OUT.stdout" 2> "$OUT.stderr"
else
  : > "$OUT.strace"
  timeout -k 5 "$TIMEOUT_S" $RUN_AS bash -c "$CMD" < /dev/null > "$OUT.stdout" 2> "$OUT.stderr"
fi
CODE=$?
END=$(date +%s.%N)
printf '%s' "$CODE" > "$OUT.exit"

python3 - "$N" "$CMD" "$TIMEOUT_S" "$CODE" "$START" "$END" <<'PY' >> "$MON/runs.jsonl"
import json, sys
n, cmd, to, code, start, end = sys.argv[1:7]
print(json.dumps({
    "n": int(n), "command": cmd, "timeout_s": int(to),
    "exit_code": int(code), "start": float(start), "end": float(end),
}))
PY

echo "=== exit code: $CODE (timeout ${TIMEOUT_S}s) ==="
echo "=== stdout ==="
head -c 12000 "$OUT.stdout"
echo
echo "=== stderr ==="
head -c 6000 "$OUT.stderr"
echo
exit 0
