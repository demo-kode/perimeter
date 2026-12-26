#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# First-time local monitoring on an already configured OpenWrt gateway.
set -eu
set -f
umask 077
export LC_ALL=C
service=/etc/init.d/perimeter-review
die() { echo "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] && [ -x "$service" ] && [ -x /usr/libexec/perimeter-dns ] ||
    die 'Run as root on OpenWrt with perimeter-review installed.'
clean_config() {
    changes=$(uci changes) || die 'Cannot check pending settings.'
    [ -z "$changes" ] || die 'Finish pending UCI or LuCI edits first.'
    [ "$(uci -q get perimeter.main.enabled)" = 0 ] &&
        [ "$(uci -q get perimeter.main.cloud)" = 0 ] ||
        die 'Existing monitor or cloud configuration. Use the manual setup guide.'
    state=$(ubus call service list '{"name":"perimeter-review"}') ||
        die 'Cannot check the Perimeter service.'
    # A disabled package can still register triggers with procd.
    case "$state" in
        *'"running"'*|*'"pid"'*) die 'Existing Perimeter service instances. Check service status.' ;;
        \{*\}) ;;
        *) die 'Cannot read Perimeter service status.' ;;
    esac
    tables=$(nft list tables 2>/dev/null) || die 'Cannot read nftables. Check firewall4.'
    printf '%s\n' "$tables" | awk '
        $1!="table" || NF!=3 {bad=1}
        {sub(/^"/, "", $3); sub(/"$/, "", $3)}
        $2=="inet" && $3=="fw4" {fw++}
        $2=="inet" && ($3=="perimeter_review" || $3=="perimeter_inbound") {busy=1}
        END {exit !(fw==1 && !bad && !busy)}
    ' || die 'Check firewall4 and nftables. Both inet perimeter_review and inet perimeter_inbound must be unused.'
}
device_ok() {
    case "$1" in
        ''|.|..|lo|-*|*[!a-zA-Z0-9_.-]*) return 1 ;;
    esac
    [ "${#1}" -le 15 ] && [ -d "/sys/class/net/$1" ]
}
clean_config
suggest() {
    info=$(ifstatus "$1" 2>/dev/null) || return 0
    name=$(printf '%s\n' "$info" | jsonfilter -e '@.l3_device' 2>/dev/null) || return 0
    if device_ok "$name"; then printf '%s' "$name"; fi
}
wan=$(suggest wan)
lan=$(suggest lan)
echo 'Use the Linux device names shown by ifstatus. Press Enter to accept a suggestion.'
printf 'Internet device [%s] ' "$wan"
read -r answer
wan=${answer:-$wan}
printf 'Primary LAN device [%s] ' "$lan"
read -r answer
lan=${answer:-$lan}
printf 'Additional LAN devices, space separated [none] '
read -r extra
check_devices() {
    seen=
    for dev in "$wan" "$lan" $extra; do
        device_ok "$dev" || die 'Invalid, missing or unavailable network device.'
        case " $seen " in *" $dev "*) die 'Choose distinct devices.' ;; esac
        seen="$seen $dev"
    done
}
check_devices
printf 'Enable local monitoring at boot for LAN %s to WAN %s. Cloud review stays off.\n' "$lan${extra:+ $extra}" "$wan"
printf 'Type ENABLE to save, or Enter to cancel '
read -r answer
[ "$answer" = ENABLE ] || { echo 'Cancelled. No changes.'; exit 0; }

clean_config
check_devices
backup=$(mktemp /tmp/perimeter-before.XXXXXX)
cp /etc/config/perimeter "$backup"
echo "Previous configuration saved until reboot in $backup"
# Use a private UCI delta directory to avoid leaving half-staged edits.
delta=$(mktemp -d /tmp/perimeter-changes.XXXXXX)
trap 'rm -f "$delta/perimeter"; rmdir "$delta"' EXIT
config() { uci -t "$delta" "$@"; }
config set "perimeter.main.wan=$wan"
config set "perimeter.main.lan=$lan"
if [ -n "$extra" ]; then
    config set "perimeter.main.extra_lans=$extra"
elif config -q get perimeter.main.extra_lans >/dev/null; then
    config delete perimeter.main.extra_lans
fi
config set perimeter.main.cloud=0
config set perimeter.main.enabled=1
config commit perimeter
# Older packages create the shared runtime directory with the caller's umask.
umask 022
"$service" enable || die 'Settings saved but startup could not be enabled. Check the backup and service.'
"$service" start || die 'Settings saved and startup enabled but start failed. Check service status or restore the backup.'
echo 'Check the heartbeat and counters, then review DNS before approving a baseline.'
