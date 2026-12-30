#!/usr/bin/env bash
# Installs a package the way people do, and checks that Hallow starts, opens its console, reads the
# logs of this machine and keeps what the console changes. Needs systemd and sudo.
#   scripts/check_package.sh hallow_1.2.3_amd64.deb
set -euo pipefail
PACKAGE="$(realpath "$1")"
AT="http://127.0.0.1:9090"

case "${PACKAGE}" in
  *.deb) sudo dpkg -i "${PACKAGE}" ;;
  *.rpm) sudo rpm -Uv "${PACKAGE}" ;;
esac
trap 'sudo journalctl -u hallow --no-pager -n 40 -o cat; sudo systemctl stop hallow' EXIT
sudo systemctl start hallow
for _ in $(seq 50); do
  curl -fsS "${AT}/readyz" >/dev/null 2>&1 && break
  sleep 0.2
done
curl -fsS "${AT}/readyz" >/dev/null
curl -fsS "${AT}/" | grep -q '<div id="root"'

echo "It finds the logs of this machine"
FOUND="$(curl -fsS -X POST "${AT}/api/v1/found")"
echo "${FOUND}"
python3 -c '
import json, sys
found = {f["id"]: f for f in json.loads(sys.argv[1])["found"]}
system = found.get("journal") or found["system"]
assert not system["locked"], "Hallow may not read the logs of the system"
' "${FOUND}"

echo "A change in the console is still there after a restart"
curl -fsS -X POST "${AT}/api/v1/config/apply" -H 'content-type: application/json' \
  -d '{"config_toml":"[pii]\nenabled = true\n","mode":"add","save":true}' | grep -q '"saved":true'
sudo systemctl restart hallow
for _ in $(seq 50); do
  curl -fsS "${AT}/readyz" >/dev/null 2>&1 && break
  sleep 0.2
done
curl -fsS "${AT}/api/v1/config/settings" | grep -q 'pii'
# (it may have tokens in it)
test "$(sudo stat -c '%a %U' /etc/hallow/hallow.toml)" = "640 hallow"
echo "The package works"
