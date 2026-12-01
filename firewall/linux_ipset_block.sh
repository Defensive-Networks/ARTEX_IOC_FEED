#!/usr/bin/env bash
# ARTEX IOC - Linux iptables + ipset block (inbound, outbound, forwarded). Run as root from this folder.
# Refresh: run again.  Remove:  ./linux_ipset_block.sh remove
set -euo pipefail
SET=artex_block
LIST="$(cd "$(dirname "$0")" && pwd)/ip_block_all.txt"
if [[ "${1:-}" == "remove" ]]; then
  for c in "INPUT src" "OUTPUT dst" "FORWARD src" "FORWARD dst"; do set -- $c
    iptables -D "$1" -m set --match-set "$SET" "$2" -j DROP 2>/dev/null || true; done
  ipset destroy "$SET" 2>/dev/null || true; echo "removed"; exit 0
fi
ipset create -exist "$SET" hash:net family inet maxelem 65536
ipset create -exist "${SET}_new" hash:net family inet maxelem 65536
ipset flush "${SET}_new"
grep -vE '^#|:|^$' "$LIST" | while read -r ip; do ipset add -exist "${SET}_new" "$ip"; done
ipset swap "${SET}_new" "$SET" && ipset destroy "${SET}_new"
for c in "INPUT src" "OUTPUT dst" "FORWARD src" "FORWARD dst"; do set -- $c
  iptables -C "$1" -m set --match-set "$SET" "$2" -j DROP 2>/dev/null || iptables -I "$1" -m set --match-set "$SET" "$2" -j DROP
done
echo "ARTEX block set loaded: $(ipset list "$SET" | grep -c '^[0-9]') entries"
