#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Noschvie
#
# Offline DynSec bootstrap (PMSS design 6.2, steps 1-4) in a work directory,
# never in the live data directory. Uses the broker's own image without its
# entrypoint (IOTstack self-repair) and without network.
#
#   dynsec-bootstrap.sh WORKDIR COMMANDS_FILE
#
# Environment:
#   IMAGE   broker image          [iotstack-mosquitto:latest]
#
# Result: WORKDIR/data/dynamic-security.json (owner 1883:1883). The
# bootstrap admin gets a random one-time password that is never shown;
# it is deleted together with role "admin" by the last commands.
# Next step (not done here): import-pwfile.py for the password hashes.
set -eu

[ $# -eq 2 ] || { echo "usage: $0 WORKDIR COMMANDS_FILE" >&2; exit 2; }
IMAGE=${IMAGE:-iotstack-mosquitto:latest}
WORK=$1
CMDS=$2
NAME=dynsec-bootstrap-$$
[ -r "$CMDS" ] || { echo "$CMDS not readable" >&2; exit 1; }

mkdir -p "$WORK/data"
WORK=$(cd "$WORK" && pwd)
[ -e "$WORK/data/dynamic-security.json" ] && {
	echo "$WORK/data/dynamic-security.json exists, refusing to overwrite" >&2; exit 1; }

PW=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')

echo "== image: $(docker run --rm --entrypoint mosquitto "$IMAGE" -h 2>/dev/null | grep -m1 'version')"

# 1. init (bootstrap admin with one-time password, role "admin")
docker run --rm --network none --entrypoint mosquitto_ctrl \
	-v "$WORK/data:/mosquitto/data" "$IMAGE" \
	dynsec init /mosquitto/data/dynamic-security.json dynsec-bootstrap "$PW" >/dev/null
# the broker drops to user mosquitto (1883) and must write the file
docker run --rm --network none --entrypoint chown \
	-v "$WORK/data:/mosquitto/data" "$IMAGE" -R 1883:1883 /mosquitto/data

# 2. temporary broker, no network, localhost only
cat > "$WORK/bootstrap.conf" <<'EOF'
allow_anonymous false
listener 1883 127.0.0.1
plugin /usr/lib/mosquitto_dynamic_security.so
plugin_opt_config_file /mosquitto/data/dynamic-security.json
EOF
docker run -d --rm --name "$NAME" --network none --entrypoint mosquitto \
	-v "$WORK/data:/mosquitto/data" -v "$WORK/bootstrap.conf:/bootstrap.conf:ro" \
	"$IMAGE" -c /bootstrap.conf >/dev/null
trap 'docker stop "$NAME" >/dev/null 2>&1 || true' EXIT

ctrl() {
	docker exec "$NAME" mosquitto_ctrl -h 127.0.0.1 -u dynsec-bootstrap -P "$PW" dynsec "$@" </dev/null 2>&1
}

i=0
until ctrl getDefaultACLAccess | grep -q '^publishClientSend'; do
	i=$((i + 1)); [ $i -lt 20 ] || { echo "broker not ready or login failed" >&2; docker logs "$NAME" >&2; exit 1; }
	sleep 0.5
done
# If the broker could not read the file, DynSec generates a default config
# with demo accounts (design 6.2): abort in that case.
if docker logs "$NAME" 2>&1 | grep -qiE 'generating a default config|Error loading Dynamic security'; then
	echo "broker did not load $WORK/data/dynamic-security.json:" >&2; docker logs "$NAME" >&2; exit 1
fi

# 3. commands; mosquitto_ctrl exits 0 even on "Not authorized": check output
set -f # no globbing of "#"
n=0
while IFS= read -r line || [ -n "$line" ]; do
	case $line in ''|'#'*) continue ;; esac
	n=$((n + 1))
	# shellcheck disable=SC2086 # split the line into arguments on purpose
	out=$(ctrl $line) || { echo "FAILED ($n): $line" >&2; echo "$out" >&2; exit 1; }
	if printf '%s' "$out" | grep -qiE 'error|not authori[sz]ed|fail|unknown|not found|invalid|not recogni[sz]ed'; then
		echo "FAILED ($n): $line" >&2; echo "$out" >&2; exit 1
	fi
	echo "ok  $line"
done < "$CMDS"
set +f

# 4. stop the broker; the one-time password is worthless from here on
docker stop "$NAME" >/dev/null
trap - EXIT
echo "== $n commands ok, result: $WORK/data/dynamic-security.json"
