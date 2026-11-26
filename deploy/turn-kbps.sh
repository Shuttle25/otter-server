#!/usr/bin/env bash
# Sets the TURN relay rate per allocation and direction ([turn] relay_kbps, M10 D129) on one node running 0.12.0+.
# Usage: turn-kbps.sh LABEL KBPS      M10 rollout: 2000; back to the M8 rate: 200
# node.toml changes only after the new file passed `otter-node check`; if the node does not come back healthy with
# "turn on" and the new rate in its log, the previous file (node.toml.pre-kbps) is restored and the node restarted.
source "$(dirname "$0")/lib.sh"
usage="usage: turn-kbps.sh LABEL KBPS"
(( $# == 2 )) || die "$usage"
label=$1 kbps=$2
[[ -n "$label" && "$label" != --* ]] || die "$usage"
[[ "$kbps" =~ ^[1-9][0-9]{1,5}$ ]] || die "KBPS must be a number from 10 to 999999 (got '$kbps')"
host_lookup "$label" || die "node $label has no SSH target: deploy/hosts.sh set $label root@HOST"
export SSH_PORT=$TARGET_PORT
probe=$(remote "$TARGET" '/usr/local/bin/otter-node version;
  if grep -q "^\[turn\]" /etc/otter/node.toml; then echo turn; else echo no-turn; fi') || die "cannot query $label ($TARGET)"
ver="" has_turn=""
{ read -r ver || true; read -r has_turn || true; } <<< "$probe"
version_ge "$ver" 0.12.0 || die "$label runs otter-node ${ver:-?}; install 0.12.0 first (deploy/upgrade-all.sh 0.12.0 --only $label)"
[[ "$has_turn" == turn ]] || die "$label has no [turn] section; turn the relay on first: deploy/turn-setup.sh $label"
say "setting relay_kbps = $kbps on $label"
remote "$TARGET" bash -s -- "$kbps" <<'REMOTE' || die "relay_kbps not changed on $label (node left on its previous config)"
set -euo pipefail
kbps=$1
cfg=/etc/otter/node.toml
trap 'rm -f /etc/otter/node.toml.new' EXIT
# drop relay_kbps lines inside [turn], write the new one right under the [turn] header
awk -v k="$kbps" '/^\[/{s=($0=="[turn]")} s && /^relay_kbps[ \t]*=/{next} {print} $0=="[turn]"{print "relay_kbps = " k}' \
  "$cfg" > /etc/otter/node.toml.new
chown root:otter /etc/otter/node.toml.new; chmod 0640 /etc/otter/node.toml.new
if ! runuser -u otter -- /usr/local/bin/otter-node check --config /etc/otter/node.toml.new >&2; then
  echo "otter-node check refused the new config" >&2; exit 1
fi
cp -p "$cfg" /etc/otter/node.toml.pre-kbps
mv /etc/otter/node.toml.new "$cfg"
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl restart otter-node
if ! /usr/local/lib/otter/health.sh >&2 ||
   ! journalctl -u otter-node --since "$since" --no-pager -o cat | grep '"msg":"turn on"' | grep -q "\"relay_kbps\":$kbps[,}]"; then
  echo "TURN did not come back with relay_kbps $kbps; restoring node.toml.pre-kbps" >&2
  mv /etc/otter/node.toml.pre-kbps "$cfg"
  systemctl restart otter-node; /usr/local/lib/otter/health.sh >&2 || true
  exit 1
fi
echo "relay_kbps is $kbps"
REMOTE
say "$label: TURN relay_kbps = $kbps"
