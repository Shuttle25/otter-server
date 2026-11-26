#!/usr/bin/env bash
# Turns the map-piece upstream ([tiles] upstream, M11 D141) on or off on one node running 0.13.0+.
# Usage: tiles-upstream.sh LABEL on|off      foreign nodes: on; a node in a censored country stays off (asks its peers)
# node.toml changes only after the new file passed `otter-node check`; if the node does not come back healthy with
# "tiles on" and the expected "upstream" value in its log, the previous file (node.toml.pre-tiles) is restored.
source "$(dirname "$0")/lib.sh"
usage="usage: tiles-upstream.sh LABEL on|off"
(( $# == 2 )) || die "$usage"
label=$1 mode=$2
[[ -n "$label" && "$label" != --* ]] || die "$usage"
[[ "$mode" == on || "$mode" == off ]] || die "$usage"
host_lookup "$label" || die "node $label has no SSH target: deploy/hosts.sh set $label root@HOST"
export SSH_PORT=$TARGET_PORT
probe=$(remote "$TARGET" '/usr/local/bin/otter-node version') || die "cannot query $label ($TARGET)"
ver=""
{ read -r ver || true; } <<< "$probe"
version_ge "$ver" 0.13.0 || die "$label runs otter-node ${ver:-?}; install 0.13.0 first (deploy/upgrade-all.sh 0.13.0 --only $label)"
say "tiles upstream $mode on $label"
remote "$TARGET" bash -s -- "$mode" <<'REMOTE' || die "tiles upstream not changed on $label (node left on its previous config)"
set -euo pipefail
mode=$1
cfg=/etc/otter/node.toml
want=false; [[ "$mode" == on ]] && want=true
trap 'rm -f /etc/otter/node.toml.new' EXIT
# drop upstream lines inside [tiles]; on: write the new one right under the header (the section is added if missing)
awk -v on="$([[ "$mode" == on ]] && echo 1 || echo 0)" '
  /^\[/{s=($0=="[tiles]")}
  s && /^upstream[ \t]*=/{next}
  {print}
  $0=="[tiles]"{seen=1; if(on) print "upstream = \"https://tiles.openfreemap.org/planet\""}
  END{if(!seen){print ""; print "[tiles]"; if(on) print "upstream = \"https://tiles.openfreemap.org/planet\""}}' \
  "$cfg" > /etc/otter/node.toml.new
chown root:otter /etc/otter/node.toml.new; chmod 0640 /etc/otter/node.toml.new
if ! runuser -u otter -- /usr/local/bin/otter-node check --config /etc/otter/node.toml.new >&2; then
  echo "otter-node check refused the new config" >&2; exit 1
fi
cp -p "$cfg" /etc/otter/node.toml.pre-tiles
mv /etc/otter/node.toml.new "$cfg"
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl restart otter-node
if ! /usr/local/lib/otter/health.sh >&2 ||
   ! journalctl -u otter-node --since "$since" --no-pager -o cat | grep '"msg":"tiles on"' | grep -q "\"upstream\":$want"; then
  echo "tiles did not come back with upstream $want; restoring node.toml.pre-tiles" >&2
  mv /etc/otter/node.toml.pre-tiles "$cfg"
  systemctl restart otter-node; /usr/local/lib/otter/health.sh >&2 || true
  exit 1
fi
echo "tiles upstream is $mode"
REMOTE
say "$label: tiles upstream $mode"
