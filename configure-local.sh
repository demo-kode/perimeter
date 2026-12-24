#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# First-time local monitoring on an already configured OpenWrt gateway.
set -eu
set -f
umask 077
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
    if nft list table inet perimeter_review >/dev/null 2>&1; then
        die 'The perimeter_review table is in use. Check the existing service.'
    fi
}
clean_config
suggest() {
    ifstatus "$1" 2>/dev/null | jsonfilter -e '@.l3_device' 2>/dev/null || :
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
seen=
for dev in "$wan" "$lan" $extra; do
    case "$dev" in
        ''|.|..|lo|*[!a-zA-Z0-9_.-]*) die 'Invalid or missing device.' ;;
    esac
    [ "${#dev}" -le 15 ] && [ -d "/sys/class/net/$dev" ] || die 'Device unavailable.'
    case " $seen " in *" $dev "*) die 'Choose distinct devices.' ;; esac
    seen="$seen $dev"
done
printf 'Enable local monitoring at boot for LAN %s to WAN %s. Cloud review stays off.\n' "$lan${extra:+ $extra}" "$wan"
printf 'Type ENABLE to save, or Enter to cancel '
read -r answer
[ "$answer" = ENABLE ] || { echo 'Cancelled. No changes.'; exit 0; }

clean_config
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
"$service" enable
"$service" restart
echo 'Check the heartbeat and counters, then review DNS before approving a baseline.'
