#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Independent of the packet collector. Only numeric aggregates cross the boundary.
exec >/dev/null 2>&1
set -f
umask 077
export LC_ALL=C
cd /var/run/perimeter-review || exit 1

uptime_ms() {
	awk '{printf "%.0f", $1*1000}' /proc/uptime
}

resources() {
	ram=$(awk '$1=="MemAvailable:" && $2~/^[0-9]+$/ {print $2; exit}' /proc/meminfo)
	overlay=$(df -kP /overlay | awk '$NF=="/overlay" && $4~/^[0-9]+$/ {print $4; exit}')
	ticks=$(awk '$1=="cpu" && NF>=9 {for(i=2;i<=9;i++) {
		if($i!~/^[0-9]+$/) exit 1
		printf "%s ", $i
	} exit}' /proc/stat)
	cpu=-1
	if [ -n "$previous" ] && [ -n "$ticks" ]; then
		cpu=$(awk -v a="$previous" -v b="$ticks" 'BEGIN {
			split(a,x); split(b,y)
			for(i=1;i<=8;i++) {
				d=y[i]-x[i]; if(d<0) exit
				total+=d; if(i!=4 && i!=5) busy+=d
			}
			if(total>0) print int(100*busy/total)
		}')
	fi
	previous=$ticks
	ram=${ram:--1}
	overlay=${overlay:--1}
	cpu=${cpu:--1}
	pressure=0
	if { [ "$ram" -ge 0 ] && [ "$ram" -lt 16384 ]; } ||
	   { [ "$overlay" -ge 0 ] && [ "$overlay" -lt 1024 ]; } ||
	   [ "$cpu" -ge 90 ]; then pressure=1; fi
}

# Bound captured output even on unsupported tools. Reject truncated or failed reads.
capture() {
	local limit="$1" data
	shift
	data=$( ("$@" && printf '\n__complete__') | head -c "$limit")
	case "$data" in
		*'
__complete__') [ "${#data}" -lt "$limit" ] || return 1
			printf '%s' "${data%__complete__}" ;;
		*) return 1 ;;
	esac
}

# Compare with the first complete observation in this process. Keep digests
# in shell memory only. A later match never erases evidence of a difference.
settings() {
	local fw up policy_digest forward_digest
	fw=$(capture 65536 uci -q show firewall) || return
	printf '%s\n' "$fw" | grep -Eq '^firewall\.[^.]+=defaults$' || return 1
	printf '%s\n' "$fw" | grep -Eq '^firewall\.[^.]+=zone$' || return 1
	# UCI emits each section followed by its options. Include zone policies,
	# rules, forwarding between zones, includes and defaults in policy.
	policy_digest=$(printf '%s\n' "$fw" | awk '
		/^firewall\.[^.=]+=/ {redirect=($0~/=redirect$/)}
		!redirect {print}' | sha256sum) || return
	[ -n "$policy_digest" ] || return 1
	: "${policy_base:=$policy_digest}"
	if [ "$policy_base" != "$policy_digest" ]; then policy_seen=1; policy=1
	else policy=$((2*policy_seen)); fi
	redirects=$(printf '%s\n' "$fw" | awk '/^firewall\.[^.=]+=redirect$/ {n++} END {print n+0}')
	offload=$(printf '%s\n' "$fw" | awk -F= '
		/\.flow_offloading(_hw)?=/ {
			gsub(/\047/,"",$2)
			if($2~/^(1|yes|true|on)$/) enabled=1
			else if($2!~/^(0|no|false|off)$/) unknown=1
		} END {print enabled?1:(unknown?-1:0)}')
	up=absent
	upnp=0
	if [ -e /etc/config/upnpd ]; then
		up=$(capture 16384 uci -q show upnpd) || { upnp=-1; return 1; }
		upnp=$(printf '%s\n' "$up" | awk -F= '
			/\.enabled=/ {
				gsub(/\047/,"",$2)
				if($2~/^(1|yes|true|on)$/) on=1
				if($2~/^(0|no|false|off)$/) off=1
			} END {print on?2:(off?1:-1)}')
	fi
	forward_digest=$({
		printf '%s\n' "$fw" | awk '
			/^firewall\.[^.=]+=/ {redirect=($0~/=redirect$/)}
			redirect {print}'
		printf '%s\n' "$up"
	} | sha256sum) || return
	[ -n "$forward_digest" ] || return 1
	: "${forward_base:=$forward_digest}"
	if [ "$forward_base" != "$forward_digest" ]; then forward_seen=1; forwards=1
	else forwards=$((2*forward_seen)); fi
}

# Accept only complete nft listings. Validate the installed guard fragment
# with the same grammar as the live rules, without executing the include.
# Interpret only bounded, recognized WAN paths. A jump can resume at
# its caller. A goto must itself deny. Unknown reachable rules fail.
layout_check() {
	awk -v table="$1" -v wan="$wan" -v lan="$lan" -v extra="$extra" '
	BEGIN {
		fragment=(table=="include")
		firewall=(table=="fw4" || fragment)
		review=(table=="perimeter_review")
		nlan=split(lan " " extra,lans)
		for(i=1;i<=nlan;i++) network[lans[i]]=1
		split("input forward",hooks)
		for(i=1;i<=2;i++) {
			h=hooks[i]
			if(firewall) {
				if(!fragment) expect[h]=h " priority 0"
				expect[i==1?"perimeter_access":"perimeter_separate"]=h " priority -10"
			} else {
				expect[h (review?"_before":"_b")]=h " priority -11"
				expect[h (review?"_after":"_a")]=h " priority 1"
			}
		}
	}
	function fail() {bad=1; exit 1}
	function normalize(s) {
		gsub(/[ \t]+/," ",s)
		sub(/^ /,"",s); sub(/ $/,"",s)
		sub(/;$/,"",s)
		gsub(/counter packets [0-9]+ bytes [0-9]+/,"counter",s)
		gsub(/, */,",",s)
		gsub(/\{ */,"{",s); gsub(/ *\}/,"}",s)
		return s
	}
	function guard(s,    p,a,j,ports) {
		if(chain=="perimeter_access") {
			if(s=="iifname \"lo\" return" && count[chain]==1) {loopback=1; return}
			p=index(s,"{")
			if(!p || !index(s,"}")) fail()
			ports=substr(s,p+1,index(s,"}")-p-1)
			if(split(ports,a,",")!=3) fail()
			for(j=1;j<=3;j++) if(a[j]!~/^(22|80|443)$/ || port[count[chain],a[j]]++) fail()
			s=substr(s,1,p-1) "PORTS" substr(s,index(s,"}")+1)
			if(s=="iifname != \"" lan "\" tcp dport PORTS counter drop") outside++
			else if(s~/^tcp dport PORTS meta mark and 0x40000000 == (0|0x0+) counter drop$/ ||
			        s~/^tcp dport PORTS meta mark & 0x40000000 == (0|0x0+) counter drop$/) unmarked++
			else fail()
		} else {
			for(j=2;j<=nlan;j++) {
				if(s=="iifname \"" lan "\" oifname \"" lans[j] "\" counter drop") {to[j]++; return}
				if(s=="iifname \"" lans[j] "\" oifname \"" lan "\" counter drop") {back[j]++; return}
			}
			fail()
		}
	}
	function aggregate(s,    side,k,j,a,n,list,dev) {
		side=(chain~/before$/?"before":"after")

		if(s~/counter name "(in_before|in_after|out_new|out_bytes)"$/) {
			sub(/counter name "/,"counter name ",s)
			sub(/"$/,"",s)
		}
		if(s=="iifname \"" wan "\" counter name in_" side) {incoming[chain]++; return}
		if(chain!="forward_after" || s!~/^iifname /) fail()
		k=index(s," oifname \"" wan "\" ")
		if(k<=9) fail()
		list=substr(s,9,k-9)
		if(list~/^\{.*\}$/) list=substr(list,2,length(list)-2)
		else if(nlan!=1) fail()
		n=split(list,a,",")
		if(n!=nlan) fail()
		for(j=1;j<=n;j++) {
			dev=substr(a[j],2,length(a[j])-2)
			if(a[j]!="\"" dev "\"" || !(dev in network) || member[count[chain],dev]++) fail()
		}
		s=substr(s,k+length(" oifname \"" wan "\" "))
		if(s=="ct state new counter name out_new") starts++
		else if(s=="counter name out_bytes") bytes++
		else fail()
	}
	function inbound(s,    side,family,ip,prefix,tail,key) {
		side=substr(chain,length(chain))
		if(index(s,"ct state BOTH ")) fail()
		sub(/ct state (\{new,invalid\}|\{invalid,new\}|invalid,new|new,invalid) /,"ct state BOTH ",s)
		sub(/\{udp,tcp\}/,"{tcp,udp}",s)
		sub(/counter name "seen_a" /,"counter name seen_a ",s)
		sub(/counter name "seen_b" /,"counter name seen_b ",s)
		for(family=4;family<=6;family+=2) {
			ip=(family==4?"ip":"ip6")
			key=side family
			prefix="iifname \"" wan "\" meta nfproto ipv" family " ct state BOTH meta l4proto "
			tail="{tcp,udp} counter name seen_" side " update @" key
			if(s==prefix tail "p {" ip " saddr . meta l4proto . th dport counter}") {
				if(seen[chain,key "p"]++) fail()
				return
			}
			if(s==prefix "!= " tail "x {" ip " saddr . meta l4proto counter}") {
				if(seen[chain,key "x"]++) fail()
				return
			}
		}
		fail()
	}
	function hook(s,    prefix) {
		prefix="type filter hook " expect[chain] "; policy "
		if(s!=prefix "accept" && !(firewall && chain~/^(input|forward)$/ && s==prefix "drop")) fail()
		if(header[chain]++ || count[chain]) fail()
		if(chain~/^(input|forward)$/) {
			print chain,s
			dropPolicy[chain]=(s==prefix "drop")
		}
	}
	function remember(s) {
		if(++rules>768 || length(s)>2048 || length(chain)>64) fail()
		body[chain,++size[chain]]=s
	}
	function onwan(dev,    a,j,n,hit) {
		if(dev~/^\{.*\}$/) dev=substr(dev,2,length(dev)-2)
		else if(index(dev,",")) fail()
		n=split(dev,a,",")
		if(!n || n>32) fail()
		for(j=1;j<=n;j++) {
			if(a[j]!~/^"[a-zA-Z0-9_.-]+"$/) fail()
			if(a[j]=="\"" wan "\"") hit++
		}
		if(hit>1) fail()
		return hit
	}
	# Code zero can render as no-route, even for non-error ICMPv6 types.
	function tuples(s,    mld,n,a,j) {
		mld=sub(/^ip6 saddr fe80::\/10 /,"",s)
		if(mld && h!="input") return 0
		if(!sub(/^icmpv6 type \. icmpv6 code /,"",s)) return 0
		if(!sub(/( limit rate [0-9]+\/second( burst [0-9]+ packets)?)? accept$/,"",s)) return 0
		if(s~/^\{.*\}$/) s=substr(s,2,length(s)-2)
		else if(index(s,",")) return 0
		n=split(s,a,",")
		for(j=1;j<=n;j++) {
			if(mld) {
				if(a[j]!~/^(130|131|132|143|mld-listener-query|mld-listener-report|mld-listener-done|mld-listener-reduction|mld2-listener-report|mldv2-listener-report) \. (0|no-route)$/) return 0
				continue
			}
			if(a[j]~/^(4|parameter-problem) \. (0|1|no-route|admin-prohibited|bad-header|unknown-header-type)$/) continue
			if(a[j]~/^(2|packet-too-big) \. (0|no-route)$/) continue
			if(h=="input" && a[j]~/^(135|136|nd-neighbor-solicit|nd-neighbor-advert) \. (0|no-route)$/) continue
			return 0
		}
		return n>0
	}
	# Older renderings include packet-too-big and neighbor discovery
	# in the type-only set. Never accept a neighbor type on forwarding.
	function types(s,    n,a,j) {
		if(!sub(/^icmpv6 type /,"",s)) return 0
		if(!sub(/( limit rate [0-9]+\/second( burst [0-9]+ packets)?)? accept$/,"",s)) return 0
		if(s~/^\{.*\}$/) s=substr(s,2,length(s)-2)
		else if(index(s,",")) return 0
		n=split(s,a,",")
		for(j=1;j<=n;j++) {
			if(a[j]~/^(1|2|3|128|129|destination-unreachable|packet-too-big|time-exceeded|echo-request|echo-reply)$/) continue
			if(h=="input" && a[j]~/^(133|134|135|136|nd-(router|neighbor)-(solicit|advert))$/) continue
			return 0
		}
		return n>0
	}
	function stock(s) {
		if(h=="input") {
			if(s~/^(meta nfproto ipv4 )?(ip protocol|meta l4proto) igmp accept$/) return 1
			if(s~/^(meta nfproto ipv6 )?ip6 (daddr fe80::\/10|saddr fc00::\/6 ip6 daddr fc00::\/6) udp dport 546 accept$/) return 1
		}
		sub(/^meta nfproto ipv6 /,"",s)
		return tuples(s) || types(s)
	}
	# Only the two narrow IPsec exceptions may use this accept helper.
	function ipsec(s,depth,    t,r) {
		sub(/^meta nfproto ipv[46] /,"",s)
		if(h!="forward" || s!~/^(meta l4proto esp|ip protocol esp|udp dport 500) (counter )?jump accept_to_lan$/) return 0
		t="accept_to_lan"
		if(size[t]!=1 || ++steps>1024 || depth>=8) fail()
		r=body[t,1]
		if(!printed[t]++) print t,r
		sub(/ counter accept$/," accept",r)
		if(r!="oifname \"" lan "\" accept") fail()
		return 1
	}
	# Only input scope covers every WAN arrival. An output-scoped
	# verdict must resume at the caller to check other destinations.
	function zoneDeny(c,depth,    r,a,out) {
		out=(c~/_to_wan$/)
		if(out && h!="forward") fail()
		if(size[c]!=1 || ++steps>1024 || depth>=8) fail()
		r=body[c,1]
		if(!printed[c]++) print c,r
		split(r,a," ")
		if(a[1]!=(out?"oifname":"iifname") || !onwan(a[2])) fail()
		r=substr(r,length(a[1])+length(a[2])+3)
		sub(/^counter /,"",r)
		if(c~/^drop_/) {
			if(r!="drop") fail()
		} else if(r!="jump handle_reject" || !walk("handle_reject",depth+1)) fail()
		return !out
	}
	function exception(s) {
		return (s~/^ct state (established|related|established,related|related,established|\{established,related\}|\{related,established\}) accept$/ ||
			s=="ct status dnat accept" ||
			s~/^(meta nfproto ipv[46] )?(tcp|udp) dport [0-9]+ accept$/ ||
			s~/^(meta nfproto ipv4 )?icmp type (8|echo-request) accept$/ ||
			s=="ct state vmap {invalid : drop,established : accept,related : accept}" ||
			s~/^ct state vmap \{(established : accept,related : accept|related : accept,established : accept)(,invalid : drop)?\}$/)
	}
	function denial(s) {
		return (s=="drop" || s=="reject" || s~/^reject with (icmpx|icmp|icmpv6) type (port-unreachable|admin-prohibited|host-unreachable|no-route)$/)
	}
	function prefixOK(family,p,    addr,a,n,j,shortened) {
		if(split(p,a,"/")!=2 || a[2]!~/^[1-9][0-9]*$/) return 0
		addr=a[1]
		if(family=="ip") {
			if(a[2]+0>32 || split(addr,a,"\\.")!=4) return 0
			for(j=1;j<=4;j++) if(a[j]!~/^(0|[1-9][0-9]?[0-9]?)$/ || a[j]+0>255) return 0
			return 1
		}
		if(a[2]+0>128 || addr~/:::|^:[^:]|[^:]:$/) return 0
		shortened=sub(/::/," ",addr)
		if(index(addr,"::")) return 0
		gsub(/:/," ",addr)
		n=split(addr,a," ")
		for(j=1;j<=n;j++) if(length(a[j])>4 || a[j]!~/^[0-9a-fA-F]+$/) return 0
		return shortened ? n<8 : n==8
	}
	# These predicates deny a subset only. Validate the verdict (including
	# any referenced helper) and keep walking even after a successful check.
	function conditional(s,depth,    a,n,j,seenPort) {
		if(s~/^meta nfproto (ipv4 ip6|ipv6 ip) saddr /) fail()
		sub(/^meta nfproto ipv[46] /,"",s)
		if(s~/^tcp dport \{[0-9,]+\} /) {
			split(s,a," ")
			n=split(substr(a[3],2,length(a[3])-2),a,",")
			# The WAN management reject adds Telnet to the three admin ports.
			# This is still a conditional verdict. Keep walking for a default deny.
			if(n<2 || n>4) fail()
			for(j=1;j<=n;j++) {
				if(a[j]!~/^(22|80|443)$/ && !(n==4 && a[j]~/^23$/)) fail()
				if(seenPort[a[j]]++) fail()
			}
			sub(/^tcp dport \{[0-9,]+\} /,"",s)
		} else if(s~/^ip6? saddr /) {
			split(s,a," ")
			if(!prefixOK(a[1],a[3])) fail()
			sub(/^ip6? saddr [^ ]+ /,"",s)
		} else if(!sub(/^udp dport 33434-33689 /,"",s)) return 0
		sub(/^counter /,"",s)
		if(denial(s)) return 1
		if(s!="jump handle_reject" || !walk("handle_reject",depth+1)) fail()
		return 1
	}
	function walk(c,depth,    j,s,a,target,terminal,scoped,matched,zone) {
		if(depth>8 || visiting[c] || !size[c] || (depth && (c in expect))) fail()
		if(c~/^(reject|drop)_(from|to)_wan$/) return zoneDeny(c,depth)
		visiting[c]=1
		if(!printed[c]++) {
			print "chain",c
			for(j=1;j<=size[c];j++) print body[c,j]
		}
		for(j=1;j<=size[c];j++) {
			if(++steps>1024) fail()
			s=body[c,j]
			if(c=="handle_reject" && s!~/^(counter )?(drop|reject|meta l4proto tcp (counter )?reject with tcp reset)( |$)/) fail()
			if(c=="input" && wan!="lo" && s~/^iif "lo" (counter )?accept$/) continue
			scoped=(s~/^iifname /)
			if(scoped) {
				split(s,a," ")
				if(!onwan(a[2])) continue
				s=substr(s,10+length(a[2]))
			}
			matched=1
			sub(/^counter /,"",s)
			sub(/ counter accept$/," accept",s)
			if(denial(s)) {terminal=1; break}
			if(stock(s) || ipsec(s,depth) || conditional(s,depth)) continue
			if(s~/^tcp flags (& \(fin \| syn \| rst \| ack\) == syn|syn \/ fin,syn,rst,ack) (counter )?jump syn_flood$/) {
				if(size["syn_flood"]!=2 || body["syn_flood",1]!~/^limit rate [0-9]+\/second burst [0-9]+ packets (counter )?return$/ ||
				   body["syn_flood",2]!~/^(counter )?drop$/) fail()
				print body["syn_flood",1],body["syn_flood",2]
				continue
			}
			if(exception(s) || s=="ct state invalid drop" ||
			   s~/^meta l4proto tcp (counter )?reject with tcp reset$/ ||
			   s~/^(ct state (established,related|related,established) )?meta l4proto \{(tcp,udp|udp,tcp)\} flow (add|offload) @[a-zA-Z0-9_]+$/) continue
			if(s~/^(jump|goto) [a-zA-Z0-9_.-]+$/) {
				target=substr(s,6)
				if(scoped && index(target,c "_")==1) zone=1
				if(walk(target,depth+1)) {terminal=1; break}
				if(s~/^goto /) fail()
				continue
			}
			fail()
		}
		visiting[c]=0
		if(!matched || (c=="handle_reject" && !terminal)) fail()
		return terminal || (!depth && zone && dropPolicy[c])
	}
	{
		s=normalize($0)
		if(s=="" || s~/^#/) next
		if(!fragment && !opened) {
			if(s!="table inet " table " {") fail()
			opened=1; next
		}
		if(closed) fail()
		if(!block) {
			if(s=="}" && !fragment) {closed=1; next}
			if(s~/^(set|map|counter|flowtable|limit|quota|ct helper) [^ ]+ \{.*\}$/) next
			if(s!~/^(chain|set|map|counter|flowtable|limit|quota|ct helper) [^ ]+ \{$/) fail()
			block=1; chain=""
			if($1=="chain") {
				chain=$2
				if(found[chain]++) fail()
				if(!firewall && !(chain in expect) && chain!~/^owner_[0-9a-f]+$/) fail()
			}
			next
		}
		if(s=="}") {block=0; next}
		if(s~/^chain / || s~/\{$/) fail()
		if(chain=="") next
		if(firewall) sub(/ comment "[^"]*"$/,"",s)
		if(!(chain in expect)) {
			if(!firewall) fail()
			if(!fragment) remember(s)
			next
		}
		if(s~/^type /) {hook(s); next}
		if(!header[chain]) fail()
		count[chain]++
		if(chain~/^perimeter_/) guard(s)
		else if(firewall) remember(s)
		else if(review) aggregate(s)
		else inbound(s)
	}
	END {
		if(bad || block || (!fragment && !closed)) exit 1
		if(firewall && !fragment) {
			for(i=1;i<=2;i++) {
				h=hooks[i]
				if(!header[h] || !walk(h,0)) exit 1
			}
			if(!found["perimeter_access"] && !found["perimeter_separate"]) exit 2
		}
		if(table=="perimeter_inbound" && !count["input_a"] && !count["input_b"] &&
		   !count["forward_a"] && !count["forward_b"]) exit 3
		for(c in expect) {
			if(!header[c]) exit 1
			if(!firewall && (review ? incoming[c]!=1 : count[c]!=4)) exit 1
		}
		if(firewall) {
			if(outside!=1 || unmarked!=1 || nlan<2) exit 1
			print "loopback",loopback+0
			for(i=2;i<=nlan;i++) if(to[i]!=1 || back[i]!=1) exit 1
		}
		if(review && (starts!=1 || bytes!=1)) exit 1
	}'
}

hooks() {
	local layout active status include digest signature
	layout=$(capture 65536 nft -y -t list table inet "$1") || return 3
	active=$(printf '%s\n' "$layout" | layout_check "$1")
	status=$?
	if [ "$1" != fw4 ]; then return "$status"; fi

	# Only an independently checked installed guard can establish coverage.
	# Losing the include during this process must never downgrade expectations.
	if [ ! -e /etc/nftables.d/85-perimeter-wired.nft ]; then
		[ "$status" = 0 ] || [ "$status" = 2 ] || return 1
		[ -z "$guard_expected" ] || return 1
		return 2
	fi
	guard_expected=1
	[ "$status" = 0 ] || return 1
	include=$(capture 16384 cat /etc/nftables.d/85-perimeter-wired.nft) || return 1
	signature=$(printf '%s\n' "$include" | layout_check include) || return 1
	[ "${active##*'
'}" = "$signature" ] || return 1
	digest=$(printf '%s\n' "$active" "$include" | sha256sum) || return 1
	[ -n "$digest" ] || return 1
	: "${active_base:=$digest}"
	[ "$digest" = "$active_base" ]
}

devices_present() {
	local dev config seen
	extra=
	[ "$(capture 64 uci -q get perimeter.main.wan)" = "$wan" ] || return 1
	[ "$(capture 64 uci -q get perimeter.main.lan)" = "$lan" ] || return 1
	config=$(capture 8192 uci -q show perimeter.main) || return 1
	if printf '%s\n' "$config" | grep -q '^perimeter\.main\.extra_lans='; then
		extra=$(capture 4096 uci -q get perimeter.main.extra_lans) || return 1
	else
		extra=
	fi
	for dev in "$wan" "$lan" $extra; do
		case "$dev" in ''|.|..|*[!a-zA-Z0-9_.-]*) return 1;; esac
		[ "${#dev}" -le 15 ] || return 1
		case " $seen " in *" $dev "*) return 1;; esac
		seen="$seen $dev"
		[ -e "/sys/class/net/$dev" ] || return 1
	done
}

# Keep only the last log line in process memory. Match a unique occurrence
# conservatively. A missing or ambiguous boundary starts a new interval.
logins() {
	local lines result
	lines=$(capture 32768 logread -l 128) && [ -n "$lines" ] || {
		cursor=
		return 1
	}
	if [ -n "$cursor" ]; then
		result=$(printf '%s\n' "$cursor" "$lines" | awk '
			NR==1 {cursor=$0; next}
			$0==cursor {matches++; next}
			!matches {next}
			/(^| )dropbear(\[[0-9]+\])?:/ {
				if(/(Password|Pubkey|Public key) auth succeeded/) ssh++
				else if(/Bad password attempt|Login attempt for nonexistent user|[Aa]uth failed/) badssh++
			}
			/(^| )uhttpd(\[[0-9]+\])?:/ && /luci/ {
				if(/accepted login|login succeeded/) web++
				else if(/failed login|login failed|invalid login|failed authentication/) badweb++
			}
			END {if(matches==1 && NR<=129) print ssh+0,badssh+0,web+0,badweb+0}')
		if [ -n "$result" ]; then auth="1 $result"; else auth="0 -1 -1 -1 -1"; fi
	else
		auth="0 -1 -1 -1 -1"
	fi
	cursor=${lines##*'
'}
}

wan=$1
lan=$2
policy_seen=0
forward_seen=0
while :; do
	start=$(uptime_ms)
	wall=$(date +%s)
	clock=-1
	if [ -n "$last_wall" ] && [ -n "$start" ] && [ -n "$last_start" ]; then
		skew=$((wall-last_wall-(start/1000-last_start/1000)))
		clock=0
		if [ "$skew" -gt 5 ] || [ "$skew" -lt -5 ]; then clock=1; cursor=; fi
	fi
	if [ "$clock" != 0 ] || [ "$((start-last_start))" -gt 90000 ]; then cursor=; fi
	last_wall=$wall
	last_start=$start
	resources
	devices=0
	devices_present && devices=1
	policy=-1 forwards=-1 redirects=-1 upnp=-1 offload=-1
	fw4=-1 aggregate=-1 inbound=-1
	auth="-1 -1 -1 -1 -1"
	if [ "$backoff" = 1 ]; then
		pressure=1
		backoff=0
	fi
	if [ "$pressure" = 0 ]; then
		settings
		fw4=0 aggregate=0 inbound=0
		if [ "$devices" = 1 ]; then
			hooks fw4
			case $? in 0) fw4=1;; 2) fw4=-1;; esac
			hooks perimeter_review && aggregate=1
			# The observer freezes and replaces its table every minute.
			# Never reuse the previous reading during that interval.
			hooks perimeter_inbound
			result=$?
			if [ "$result" = 3 ]; then
				sleep 1
				hooks perimeter_inbound
				result=$?
			fi
			case "$result" in 0) inbound=1;; 3) inbound=-1;; esac
		fi
		logins
	else
		cursor=
	fi
	end=$(uptime_ms)
	duration=-1
	if [ -n "$start" ] && [ -n "$end" ]; then
		duration=$((end-start))
		# Never refresh old evidence after a blocked command returns.
		if [ "$duration" -gt 5000 ]; then
			backoff=1
			cursor=
			auth="-1 -1 -1 -1 -1"
		fi
		if [ "$duration" -gt 90000 ]; then
			rm -f watch
			sleep 60
			continue
		fi
	fi
	printf '1 %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s\n' \
		"$ram" "$overlay" "$cpu" "$duration" "$pressure" "$policy" "$forwards" \
		"$redirects" "$upnp" "$offload" "$devices" "$fw4" "$aggregate" "$inbound" "$clock $auth" >watch.new &&
		chgrp perisense watch.new && chmod 0640 watch.new && mv -f watch.new watch
	sleep 60
done
