#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# No output to procd, including nft diagnostics containing element keys.
exec >/dev/null 2>&1
set -efu
umask 077
export LC_ALL=C
dir=/tmp/perimeter-inbound
report=/var/run/perimeter-review/public/status.json
mkdir -m 700 "$dir" 2>/dev/null || :
[ ! -L "$dir" ] && [ "$(stat -c '%u:%a' "$dir")" = 0:700 ] || exit 1
cd "$dir"
cleanup() {
	if [ -f owner ]; then
		read -r id <owner || return 1
		printf '%s\n' "$id" | grep -Eq '^[0-9a-f]{32}$' || return 1
		if nft list chain inet perimeter_inbound "owner_$id" >/dev/null 2>&1; then
			nft delete table inet perimeter_inbound || return 1
		elif nft list table inet perimeter_inbound >/dev/null 2>&1; then
			return 1
		fi
		rm -f owner
	fi
}
stop() {
	trap - EXIT TERM INT HUP
	rm -f current next rules freeze
	cleanup
}
if [ "$1" = --stop ] && [ "$#" = 1 ]; then rm -f pid; stop; rmdir "$dir" || :; exit; fi
wan=$1
case "$wan" in ''|.|..|-*|*[!a-zA-Z0-9_.-]*) exit 1;; esac
[ "${#wan}" -le 15 ]
# A second invocation must never tear down another live sample.
if [ -f pid ]; then
	read -r prior <pid
	case "$prior" in ''|*[!0-9]*) exit 1;; esac
	if kill -0 "$prior"; then exit 1; fi
fi
echo $$ >pid
trap 'rm -f pid; stop' EXIT
trap 'exit 1' TERM INT HUP
cleanup
rm -f current
id=$(tr -d '-' </proc/sys/kernel/random/uuid)
printf '%s\n' "$id" | grep -Eq '^[0-9a-f]{32}$'
{
	echo 'create table inet perimeter_inbound {'
	echo "chain owner_$id { }"
	for side in b a; do
		echo "counter seen_$side { }"
		for family in 4 6; do
			echo "set ${side}${family}p { type ipv${family}_addr . inet_proto . inet_service; flags dynamic,timeout; timeout 2m; size 128; }"
			echo "set ${side}${family}x { type ipv${family}_addr . inet_proto; flags dynamic,timeout; timeout 2m; size 128; }"
		done
		priority=-11
		if [ "$side" = a ]; then priority=1; fi
		for hook in input forward; do
			echo "chain ${hook}_$side {"
			echo "type filter hook $hook priority $priority; policy accept;"
			for family in 4 6; do
				ip=ip
				if [ "$family" = 6 ]; then ip=ip6; fi
				match="iifname \"$wan\" meta nfproto ipv$family ct state { new, invalid }"
				echo "$match meta l4proto { tcp, udp } counter name seen_$side update @${side}${family}p { $ip saddr . meta l4proto . th dport counter }"
				echo "$match meta l4proto != { tcp, udp } counter name seen_$side update @${side}${family}x { $ip saddr . meta l4proto counter }"
			done
			echo '}'
		done
	done
	echo '}'
} >rules
for chain in input_b forward_b input_a forward_a; do
	echo "flush chain inet perimeter_inbound $chain"
done >freeze

# Numeric nft text stays in a pipe. Reconcile both sums before releasing any keys.
summarize() {
	awk '
	function fail() { bad=1; exit 1 }
	function ipv4(s,    oct,i) {
		if(length(s)>15 || split(s,oct,"[.]")!=4) return 0
		for(i=1;i<=4;i++)
			if(oct[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || oct[i]+0>255) return 0
		return 1
	}
	function words(s,    part,n,i) {
		if(s=="") return 0
		if(s~/^:|:$/) fail()
		n=split(s,part,":")
		for(i=1;i<=n;i++)
			if(length(part[i])>4 || part[i]!~/^[0-9a-fA-F]+$/) fail()
		return n
	}
	function ipv6(s,    tail,pos,left,right) {
		if(length(s)>45 || !index(s,":") || index(s,":::")) return 0
		# A dotted tail consumes exactly two 16-bit words.
		if(index(s,".")) {
			tail=s
			sub(/^.*:/,"",tail)
			if(!ipv4(tail)) return 0
			s=substr(s,1,length(s)-length(tail)) "0:0"
		}
		pos=index(s,"::")
		if(!pos) return words(s)==8
		left=substr(s,1,pos-1)
		right=substr(s,pos+2)
		if(index(right,"::")) return 0
		return words(left)+words(right)<8
	}
	function entry(s,    n,v,p,port,k,c,side,ip) {
		gsub(/^[ \t]+|[ \t]+$/, "", s)
		if (s=="") return
		gsub(/ (timeout|expires) [0-9dhms.]+/,"",s)
		n=split(s,v,/[ \t]+/)
		p=(substr(group,3)=="p" ? 6 : 4)
		if(n!=p+4 || v[2]!="." || v[p]!="counter" || v[p+1]!="packets" || v[p+3]!="bytes" ||
		   v[p+2]!~/^[0-9]+$/ || v[p+4]!~/^[0-9]+$/) fail()
		ip=v[1]
		if(substr(group,2,1)=="4" ? !ipv4(ip) : !ipv6(ip)) fail()
		if(v[3]=="tcp") v[3]=6
		if(v[3]=="udp") v[3]=17
		if(v[3]!~/^[0-9]+$/ || v[3]>255) fail()
		port="-"
		if(p==6) {
			if(v[4]!="." || v[5]!~/^[0-9]+$/ || v[5]>65535 || (v[3]!=6 && v[3]!=17)) fail()
			port=v[5]
		} else if(v[3]==6 || v[3]==17) fail()
		k=ip " " v[3] " " port
		side=substr(group,1,1)
		if((side,k) in counts) fail()
		c=v[p+2]+0
		if(c<1 || c>1000000000) fail()
		counts[side,k]=c
		sum[side]+=c
		keys[k]=1
		if(++size[group]>=128) full=1
	}
	/READ_FAILED/ { fail() }
	$1=="counter" && $2~/^seen_[ab]$/ { counter=substr($2,6); next }
	counter!="" {
		if($1!="packets" || $2!~/^[0-9]+$/ || $3!="bytes" || seen[counter]++) fail()
		total[counter]=$2+0
		counter=""; next
	}
	$1=="set" {
		if($2!~/^[ab][46][px]$/ || sets[$2]++) fail()
		group=$2; groups++; next
	}
	$1=="elements" {
		if(!group || elements || listed[group]++) fail()
		sub(/^[^{]*[{]/,""); elements=1
	}
	elements {
		if(sub(/[}][ \t]*$/,"")) elements=0
		n=split($0,entries,",")
		for(i=1;i<=n;i++) entry(entries[i])
		next
	}
	$1=="}" { group="" }
	END {
		if(bad || counter || elements || groups!=8 || !seen["a"] || !seen["b"]) exit 1
		if(full || total["a"]!=sum["a"]+0 || total["b"]!=sum["b"]+0) { print "limited"; exit }
		for(k in keys) {
			d=counts["b",k]-counts["a",k]
			if(d<0) { print "limited"; exit }
			if(d>0) { delta[k]=d; rows++; blocked+=d }
		}
		printf "ok %d %.0f\n",rows+0,blocked+0
		for(rank=1;rank<=8;rank++) {
			best=""
			for(k in delta) if(best=="" || delta[k]>delta[best] || (delta[k]==delta[best] && k<best)) best=k
			if(best=="") break
			printf "%s %.0f\n",best,delta[best]
			delete delta[best]
		}
	}'
}
stream() { jsonfilter -i "$report" -e '@.StreamID'; }
while :; do
	[ -e "/sys/class/net/$wan" ]
	start=$(stream || :)
	if [ -z "$start" ]; then [ "${2:-}" != --once ] || exit 1; sleep 5; continue; fi
	printf '%s\n' "$start" | grep -Eq '^[a-zA-Z0-9_-]{1,96}$'
	echo "$id" >owner
	from=$(date +%s)
	nft -f rules
	sleep 60 &
	wait $!
	nft list chain inet perimeter_inbound "owner_$id"
	# A cleared after-chain must not turn every packet into a reported block.
	layout=$(nft -nn -t list table inet perimeter_inbound)
	printf '%s\n' "$layout" | awk '
		$1=="chain" { chain=$2 }
		$1=="type" && $2=="filter" && $3=="hook" {
			if(chain!=$4 "_a" && chain!=$4 "_b") exit 1
			hooks[chain]++
		}
		/update @[ab][46][px]/ {
			for(i=1;i<=NF;i++) if($i=="update") {
				key=substr($(i+1),2)
				if(substr(chain,length(chain))!=substr(key,1,1) || rules[chain,key]++) exit 1
				n[chain]++
			}
		}
		END {
			split("input_b forward_b input_a forward_a", names, " ")
			for(i=1;i<=4;i++) if(hooks[names[i]]!=1 || n[names[i]]!=4) exit 1
		}'
	nft -f freeze
	to=$(date +%s)
	result=$( (nft -nn list table inet perimeter_inbound || echo READ_FAILED) | summarize) || result=invalid
	cleanup
	if [ "$start" != "$(stream)" ] || [ ! -e "/sys/class/net/$wan" ] ||
	   [ "$((to-from))" -lt 59 ] || [ "$((to-from))" -gt 75 ]; then
		result=mismatch
	fi
	printf '1 %s %s %s %s\n' "$start" "$from" "$to" "$result" >next
	mv -f next current
	if [ "${2:-}" = --once ]; then trap - EXIT; rm -f pid rules freeze; exit 0; fi
done
