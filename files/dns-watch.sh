#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The root-only baseline is never learned automatically. Publish state names only.
set -eu
umask 077
base=/etc/perimeter-dns.baseline
runtime=/var/run/perimeter-review
resolvers=/tmp/resolv.conf.d/resolv.conf.auto

fingerprint() {
	# UCI show includes staged changes. Never write or log its raw output.
	dhcp=$(uci -q show dhcp) || return 1
	network=$(uci -q show network) || return 1
	[ -n "$dhcp" ] && [ -n "$network" ] || return 1
	policy=$(printf '%s\n' "$dhcp" "$network" | awk '
		/^dhcp\.[^.]+\.(server|noresolv|resolvfile|serversfile|port|dns|dns_service|ra_dns|ra|dhcpv6|interface|ignore|dhcp_option|dhcp_option_force)=/ ||
		/^network\.[^.]+\.(dns|peerdns|dns_metric|dns_search)=/
	') || return 1
	# netifd can withdraw its file along with the WAN lease. Keep checking
	# policy while offline and compare the empty set against the baseline.
	upstream=
	if [ -e "$resolvers" ]; then
		upstream=$(awk '$1 == "nameserver" {print $2}' "$resolvers") || return 1
	fi
	a=$(printf '%s\n' "$policy" | sha256sum) || return 1
	b=$(printf '%s\n' "$upstream" | sha256sum) || return 1
	printf '%s %s\n' "${a%% *}" "${b%% *}"
}

compare() {
	[ -e "$base" ] || { echo unarmed; return; }
	read -r approved_policy approved_upstream < "$base" || return 1
	[ "${#approved_policy}" = 64 ] && [ "${#approved_upstream}" = 64 ] || return 1
	case "$approved_policy$approved_upstream" in *[!0-9a-f]*) return 1 ;; esac
	if [ "$1" != "$approved_policy" ]; then
		if [ "$2" != "$approved_upstream" ]; then echo both; else echo policy; fi
	elif [ "$2" != "$approved_upstream" ]; then echo upstream
	else echo ok
	fi
}

case "${1:-}" in
	approve)
		# Refuse an accidental enrollment of pending UCI edits.
		pending=$(uci changes) || exit 1
		[ -z "$pending" ] || { echo 'Resolve pending UCI edits first' >&2; exit 1; }
		pair=$(fingerprint) || exit 1
		printf '%s\n' "$pair" > "$base.new"
		mv -f "$base.new" "$base"
		;;
	watch)
		while :; do
			state=unavailable
			if pair=$(fingerprint); then
				state=$(compare "${pair%% *}" "${pair#* }") || state=unavailable
			fi
			printf '%s\n' "$state" > "$runtime/dns.new"
			chgrp perisense "$runtime/dns.new"
			chmod 0640 "$runtime/dns.new"
			mv -f "$runtime/dns.new" "$runtime/dns"
			sleep 2
		done
		;;
	*) echo 'Use watch or approve' >&2; exit 1 ;;
esac
