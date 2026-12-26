#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Separate counter-only hooks bracket management guards (-10) and fw4 (0).
set -eu
wan=$1
lan=$2
extra_lans=$(uci -q get perimeter.main.extra_lans 2>/dev/null || :)
# Split only on shell whitespace, with pathname expansion disabled.
set -f
set -- "$lan" $extra_lans
seen=
for dev in "$wan" "$@"; do
	case "$dev" in
		''|.|..|*[!a-zA-Z0-9_.-]*) exit 1 ;;
	esac
	[ "${#dev}" -le 15 ] || exit 1
	case " $seen " in
		*" $dev "*) exit 1 ;;
	esac
	seen="$seen $dev"
done
lan_match=
for dev do
	lan_match="${lan_match:+$lan_match, }\"$dev\""
done
if [ "$#" -gt 1 ]; then
	lan_match="{ $lan_match }"
fi

interfaces_present() {
	for dev do
		[ -e "/sys/class/net/$dev" ] || return 1
	done
}
cd /var/run/perimeter-review
umask 027
# Refuse a namespace collision with an existing administrator-owned table.
if nft list table inet perimeter_review >/dev/null 2>&1; then
	[ -f owned ] || { echo "perimeter_review table already exists" >&2; exit 1; }
	nft delete table inet perimeter_review
fi
nft -f - <<EOF
create table inet perimeter_review {
	counter in_before { }
	counter in_after { }
	counter out_new { }
	counter out_bytes { }
	chain input_before {
		type filter hook input priority -11; policy accept;
		iifname "$wan" counter name in_before
	}
	chain input_after {
		type filter hook input priority 1; policy accept;
		iifname "$wan" counter name in_after
	}
	chain forward_before {
		type filter hook forward priority -11; policy accept;
		iifname "$wan" counter name in_before
	}
	chain forward_after {
		type filter hook forward priority 1; policy accept;
		iifname "$wan" counter name in_after
		iifname $lan_match oifname "$wan" ct state new counter name out_new
		iifname $lan_match oifname "$wan" counter name out_bytes
	}
}
EOF
touch owned

while :; do
	if ! interfaces_present "$wan" "$@"; then
		rm -f counters
		sleep 15
		continue
	fi
	nft -j -a list table inet perimeter_review > counters.tmp
	chgrp perisense counters.tmp
	mv -f counters.tmp counters
	sleep 300
done
