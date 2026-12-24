#!/usr/bin/env bash
# Exercise the exact shell watcher with synthetic input and isolated files.
set -euo pipefail
cd "$(dirname "$0")/.."
dir=$(mktemp -d ./lab/test.XXXXXXXX)
trap 'rm -f "$dir"/{base,base.new,dns,dns.new,resolvers,watch}; rmdir "$dir"' EXIT
sed -e "s|^base=.*|base=$dir/base|" -e "s|^runtime=.*|runtime=$dir|" \
    -e "s|^resolvers=.*|resolvers=$dir/resolvers|" -e 's/chgrp perisense /: /' \
    -e 's/sleep 2/break/' files/dns-watch.sh > "$dir/watch"
uci() {
    if [[ $1 = changes ]]; then echo "$pending"; return; fi
    case $3 in
        network) echo "network.wan.peerdns='1'" ;;
        dhcp) echo "dhcp.lan.dhcp_option='6,$dns'"; echo "dhcp.lan.start='$unrelated'" ;;
    esac
}
check() {
    (source "$dir/watch" watch)
    [[ $(cat "$dir/dns") = "$1" ]] || { echo "Expected $1"; exit 1; }
}
pending=
dns=192.0.2.1
unrelated=100
echo 'nameserver 192.0.2.10' > "$dir/resolvers"
check unarmed
(source "$dir/watch" approve)
check ok
unrelated=200
check ok
dns=192.0.2.2
check policy
echo 'nameserver 2001:db8::1' > "$dir/resolvers"
check both
dns=192.0.2.1
check upstream
rm -f "$dir/resolvers"
check upstream
dns=192.0.2.2
check both
echo 'nameserver 192.0.2.10' > "$dir/resolvers"
check policy
dns=192.0.2.1
check ok
pending=changed
if (source "$dir/watch" approve) 2>/dev/null; then exit 1; fi
echo broken > "$dir/base"
check unavailable
echo 'DNS watcher cases passed'
