# Perimeter

Perimeter is an optional OpenWrt package with a LuCI dashboard. It checks for DNS configuration changes and unusual traffic volumes. You can also run the [Windows companion](windows/README.md) independently or pair it with a router. The [optional Windows service](windows-service/README.md) adds live process events.

## Install on an existing OpenWrt gateway

1. Use a trusted signed `perimeter-review` APK matching the router's OpenWrt 25.12 release and package architecture. Follow [signature verification and installation](SETUP.md#prepare-the-gateway) over a trusted wired connection. This repository provides source only. OpenWrt and its SDK are separate. See [stop or remove](SETUP.md#stop-or-restore) for rollback.
2. Run `perimeter-setup` as root on the router. Confirm the actual WAN and LAN devices and type `ENABLE` to start local monitoring. The command comes with the package. For upgrades, [check existing settings](SETUP.md#manual-configuration) instead.
3. Open **Status > Perimeter review** in LuCI. [Verify the heartbeat](SETUP.md#verify-operation) and [approve DNS separately](SETUP.md#approve-dns) after checking the resolvers. Stock firewall4 users can see limited coverage for optional wired guards. Perimeter installs no management restrictions or LAN isolation rules.

Local checks work without a cloud account. The router and PC each have their own opt-in AI review settings.

This experimental package runs on the gateway and defaults to disabled. Root helpers collect nftables counters and compare DNS settings locally. The unprivileged `perisense` process publishes reports. Only the optional `perimeter` worker can read the ChatGPT session as a service user. It requests reviews for sustained traffic anomalies through a single-slot queue. No review can change firewall policy.

## Build and test

### Maintainers only

On Linux, use Python 3 and a separate OpenWrt SDK matching the target release and architecture. Development targets OpenWrt 25.12.7. Keep the SDK's release-matched feed configuration, including the packages feed. Avoid mixing releases or snapshot feeds. In the SDK root, prepare the feeds with `./scripts/feeds update -a` followed by `./scripts/feeds install -a` if not already prepared. This step can require network access. Check that Go 1.23 or newer, firewall4, ca-bundle and coreutils-stat are available. The package appears in menuconfig only when `feeds/packages/lang/golang/golang-package.mk` exists.

Use physical paths without symlinks for the checkout and SDK (`pwd -P` in each). From the Perimeter root, set `OPENWRT` to the absolute SDK path. The offline exporter also works without an SDK if given a new directory under any existing parent. It copies only the [listed inputs](tools/export-package.py), refuses links and existing destinations, and needs no sibling checkout. Update the manifest when adding router sources. Review the listed files for local edits before building.

```sh
(
    set -eu
    python3 tools/export-package.py "${OPENWRT:?Set OPENWRT to the SDK}/package/perimeter-review"
    cd "$OPENWRT"
    make menuconfig
    # Select Network -> perimeter-review as a module (M) and save.
    make package/perimeter-review/compile V=s
    find "$OPENWRT/bin" -type f -name 'perimeter-review*.apk' -print
)
```

### Verify the release APK

Check the version, release and target. Some SDKs sign only the repository index. Verify the **individual APK** with a full host APK v3 installation and only the expected signing public key. The SDK default paths are `$OPENWRT/public-key.pem` and `$OPENWRT/private-key.pem`. Use these only if they are your controlled signing pair. Otherwise substitute the corresponding existing release key paths. Keep the private key on the signing host, outside the checkout and all distributed files.

Set `APK` to the absolute path of the chosen build. On the build host, use a fresh directory with only the public key. Stop on any error.

```sh
keys=$(mktemp -d /tmp/perimeter-keys.XXXXXX) &&
    cp "$OPENWRT/public-key.pem" "$keys/public-key.pem" &&
    apk --keys-dir "$keys" verify "${APK:?Set APK to the absolute package path}"
```

If verification fails, investigate first. Never re-sign an unexplained failure. For a known unsigned build from your own trusted SDK, use the full host `apk adbsign` applet on a fresh copy. Use the same public key directory and set `SIGNED_APK` to a new absolute output path ending in `.apk`.

```sh
(
    set -euC
    cat "$APK" > "${SIGNED_APK:?Set SIGNED_APK to a new path}"
    apk adbsign --sign-key "$OPENWRT/private-key.pem" "$SIGNED_APK"
    apk --keys-dir "$keys" verify "$SIGNED_APK"
)
```

Release only the verified Perimeter APK and the corresponding public key. Provide the exact PEM file's `sha256sum "$keys/public-key.pem"` digest through a separate authenticated channel for [gateway verification](SETUP.md#prepare-the-gateway).

See [offline tests](lab/README.md) and the [Windows service build](windows-service/README.md#build-and-test-without-administration).

For a host test and a standalone cross-build with Go 1.23 or newer, run the following inside this package's `src` directory.

```sh
go test ./...
GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 go vet ./...
GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /tmp/perimeter-review .
```

The standalone executable needs the packaged helpers, configuration and service accounts. Use the APK for installation.

## Local-only commissioning

Use [guided setup](SETUP.md#guided-first-setup) for a fresh installation or [manual configuration](SETUP.md#manual-configuration) to change devices on a running gateway. Both paths cover single and multiple LANs, boot startup, status checks and rollback. Review the DNS baseline separately after confirming connectivity.

The collector measures outbound traffic on the selected LAN devices together. IPv4 and IPv6 share counters when they traverse those devices. A missing device suspends counter snapshots until it returns. The LuCI view under **Status → Perimeter review** inherits the router's management access rules. Keep access limited to trusted networks.

### Reading the dashboard

Start with the banner for current issues and suggested checks.

**Blocked inbound · sample** is a separate, local administrator view. It shows up to eight combinations of observed source address, IP protocol and destination port ordered by estimated blocks. Bars are relative to the busiest combination. Ports are shown only for TCP and UDP. The times and totals refer to this sample alone. Addresses can be spoofed or shared. They cannot identify a person, explain a firewall decision or reconstruct previous chart readings.

The independent inbound procd instance brackets filter priority 0 on WAN input and forwarding in its own inet table, `perimeter_inbound`. It counts new and invalid IPv4 and IPv6 packets with no verdict changes. Other hooks at the same priority, in-flight packets, fragments, offload and brief gaps between samples can affect coverage. Each minute it freezes both sides, checks all eight dynamic sets against separate packet counters, then subtracts matching after counts from before counts. Each set holds at most 128 keys with a two-minute timeout. Saturation, mismatched totals or negative differences suppress the entire ranking. An empty valid sample means no estimated blocks in that subset. Unavailable dynamic counters or permissions leave the aggregate charts usable.

Only the root-owned 0600 tmpfs file `/tmp/perimeter-inbound/current` supplies the breakdown through rpcd file.read. A record starts with `1 STREAM START END ok COMBINATIONS BLOCKS` (Unix seconds), then up to eight lines of `IP PROTOCOL PORT COUNT` with numeric protocols and a dash for absent ports. Failure records replace the suffix beginning at `ok` with `limited`, `invalid` or `mismatch`. LuCI rejects other streams and samples over two minutes behind the heartbeat. Accepted traffic stays out of the summary. No addresses are added to reports, browser storage, logs, DNS lookups or cloud requests. Stopping Perimeter clears the sample and its owned table.

The separate `perimeter-inbound` ACL group grants only `file.read` on that exact sample path. Its grant sits in the rpcd write tier so a wildcard read-only session does not inherit it. It grants no file changes or directory listing. Full administrators with wildcard write access inherit this group. The aggregate-only `perimeter-review` grant is unchanged. Effective access depends on all assigned groups, including any broader file permissions or explicit assignment of this group's write tier. The dashboard keeps aggregate charts available when sample access is denied.

After a separately approved installation, sign out and use fresh sessions because existing sessions may retain their old grants. With a current sample present, verify that a full administrator can read it and that the reporter can read only the aggregate report and is denied the sample. Also verify denial for a wildcard read-only session without broader grants. Check access outcomes without recording addresses. No account grant changes or rpcd restart are required by the installer.

The graphite view follows [Unslop](https://github.com/heydamir/unslop/blob/main/skills/unslop/SKILL.md) by Damir Sokolovsky ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), adapted for LuCI.

**Recent activity** includes past alerts, even after conditions return to normal. If the report stops updating, check the service and the clocks before relying on the readings.

The charts show uploads, new outbound packets and estimated inbound denials. Each bar covers five minutes and each chart uses its own peak as the scale. The large numbers show the latest complete window. Hover, tap or use the arrow keys to inspect individual bars. Dashes indicate missing readings. The router includes up to 12 complete windows from the last hour in the local report and keeps that history in RAM. After a restart, the charts fill in as new samples arrive. An older collector without history supplies only one window.

Chart times use your device's time zone. Expand **Technical details** for UTC timestamps and retained events. The [offline preview](lab/README.md#dashboard-preview) shows how different conditions look.

**Recent activity** groups consecutive five-minute alerts of the same type. **Mark reviewed** covers the readings currently in that group. **Clear reviewed** hides reviewed entries. Use **Show cleared** and **Restore** to bring one back. These choices stay in this browser, or just on this page if browser storage is unavailable. They leave the router's history intact. New readings appear separately.

During learning, only uploads of at least 100 MiB or an estimated 500 or more blocked inbound packets in five minutes trigger traffic warnings. Check backups and file syncs for uploads, and firewall logs and port forwards for repeated inbound bursts. Outbound packets remain in the charts. LuCI hides packet-only learning alerts from older collectors without deleting readings or review decisions.

For example, 773 outbound packets, 46 MiB uploaded and 118 estimated inbound blocks in five minutes give an ordinary learning reading. The 118 estimates packets dropped or rejected by the firewall. It cannot tell you who sent them, why they were blocked or how many senders were involved.

Reviewing the latest learning alert quiets its banner for that window. Active DNS changes, sustained spikes and service problems stay visible until the condition changes. Reviewing a DNS event does not approve DNS settings.

## DNS integrity

**Agentic review** checks a changed automatic upstream list locally in LuCI. During a fresh upstream or combined alert, the browser uses the current LuCI session to read netifd's resolver file. **Known public DNS** means every listed address matches a published endpoint from [Cloudflare](https://developers.cloudflare.com/1.1.1.1/ip-addresses/), [Google](https://developers.google.com/speed/public-dns/docs/using) or [Quad9 Secure](https://docs.quad9.net/services/). **Unverified DNS** includes ISP and private servers, unknown entries and missing or unreadable lists. The dashboard sends no resolver data to an agent, makes no test queries and grants no extra access to the Windows reporter.

This identifies listed addresses only. It cannot authenticate a DNS reply, validate custom forwarding rules or tell who changed a setting. Policy-only changes require separate review. A recognized address never clears an alert or updates the baseline.

On the lab gateway, verify the selected DNS and DHCP settings and active resolvers through a trusted console. Wait for normal WAN connectivity and resolve any pending UCI edits first. Run `/usr/libexec/perimeter-dns approve` as root only after confirming the configuration. Check that the dashboard changes from **Awaiting approval** to **Matches the approved baseline**. After a planned change, inspect the new values before explicitly approving again. Never approve an unexplained warning.

The helper compares selected fields in `uci show dhcp` and `uci show network` (including staged edits) and nameservers in `/tmp/resolv.conf.d/resolv.conf.auto` every two seconds. The two hashes stay in the root-only `/etc/perimeter-dns.baseline`. The analyst receives a classification only. Loss of the resolver file counts as an empty upstream list so local checks continue offline. Lease changes, list reordering and unrelated DHCP options can also trigger warnings. This check cannot verify DNS responses, every client resolver, actual IPv6 advertisements or a gateway compromised at root.

Reports carry a 20-second heartbeat and update immediately on observed transitions. A DNS watcher reading older than six seconds is unavailable. The last 16 DNS transitions and an overflow count are kept in `/etc/perimeter-events/history.json`. The first incident is saved immediately. Later writes are coalesced for up to one minute so abrupt shutdown can lose recent changes. Event storage faults appear separately. Restarting the analyst resets its stream and sequence. A router reboot changes the boot ID too. DNS events never trigger cloud review.

## Router checks

A separate root watcher runs at startup and about once a minute. The analyst reads a group-readable RAM file of at most 256 bytes. Missing, malformed or over-90-second-old samples omit the optional schema 2 `Watch` object. A reading of -1 means unknown. The DNS journal, traffic history, review mailbox and cloud request receive none of these fields.

The first successful UCI observations in the running watcher establish two private in-memory references. One covers firewall defaults, zone isolation, forwarding between zones and access rules including WAN. The other covers redirect sections and upnpd configuration. A match is no endorsement. While settings differ the dashboard says changed. Once the original settings return, reverted stays visible for the rest of the watcher process unless another difference takes precedence. Unavailable readings temporarily hide these indicators. The separate live rules check reports current mismatches and clears on a match. Firewall reloads leave the watcher running. Restarting the watcher or rebooting discards both references and change history. There is no acknowledgment or approval control for these comparisons. Verify the intended policy independently before any planned restart. A full service restart also discards RAM traffic learning, recent login totals and chart windows and starts a new stream. DNS approval remains separate. Staged changes, reordering and cosmetic edits can register. Changes between polls, unrelated include contents and live UPnP mappings can escape detection. Redirect counts include disabled entries. Settings alone cannot establish reachability.

The watcher checks complete numeric-priority nft listings. For fw4 input and forward at priority 0 it follows the configured WAN through exact interface names or simple sets, ordered jumps and reject helpers. It requires a terminal drop or reject, or a matching zone jump that falls through to a drop policy. Recognized exceptions include established and related traffic, destination NAT, individual transport ports and selected ICMP layouts. The stock profile also recognizes loopback input, IGMP, scoped DHCPv6 and MLD, ICMPv6 type/code pairs and narrow ESP and UDP 500 jumps to a helper restricted to the configured primary LAN. Packet-too-big accepts only code zero in type/code pairs. Neighbor solicitation and advertisement pairs also require zero and are input-only. Management port lists, the UDP traceroute range and source-prefix denials cover only matching traffic. A WAN output drop or reject covers only that destination. The watcher continues checking the remaining path for default denial. Referenced helper rules participate in the private comparison. Review exceptions independently. Unsupported reachable rules, missing targets and cycles limit coverage. The parser caps stored rules at 768, traversal at 1,024 steps and nesting at eight jumps. For the wired guard profile it checks both the installed `/etc/nftables.d/85-perimeter-wired.nft` fragment (16 KiB maximum) and live priority -10 chains. Management TCP ports 22, 80 and 443 must drop outside the primary LAN and without the required mark. Forwarding must drop in both directions between the primary LAN and each extra LAN. Without the include, observed fw4 dispatch leaves these protections unverified. A private process-lifetime reference detects changes to the include and selected active rules, ignoring live packet and byte totals. It confers no approval. These checks do not verify who sets the mark, every reachable chain, or actual exposure.

Both observers must match the configured WAN, hook directions and priorities. Aggregate rules require the exact LAN set, new-state starts and unrestricted outbound bytes. Every inbound chain needs separate IPv4 and IPv6 updates for TCP/UDP ports and other protocols with the matching side counter. After missing or frozen inbound evidence the watcher waits one second and retries once. Persistent gaps remain unknown until the next poll. Unsupported layouts, missing rules and truncated output limit coverage. The watcher never carries forward an earlier success.

The watcher also checks device presence, configured offload and wall time against uptime (over five seconds of drift). The analyst checks for a complete recent counter window. These checks cannot prove rule effectiveness. Each login reading covers recognized Dropbear and LuCI messages since the previous sample in the last 128 log lines (32 KiB maximum). The analyst sums up to five consecutive readings, preserving the last individual reading for older clients. The optional Watch.Recent object gives the exact sample count and four totals. Counts never clip within this window (at most 640 combined). Repeated reads of one sample add nothing. Missing or ambiguous log boundaries, oversized reads, pressure, clock jumps, missed intervals over 90 seconds and restarts clear the window. The first log read only sets a boundary. Startup, pressure, ambiguous overlap, rotation or high volume pushing the last observed line out of the bounded log read can leave gaps. Diagnostics show successful logins. Only failed attempts trigger the login activity warning. Unsupported formats or disabled logging can hide attempts even with zero matches. No log lines or configuration fingerprints are written to disk or included in reports.

Available RAM below 16 MiB, overlay free space below 1 MiB or CPU busy at least 90% pauses configuration, nft and login checks until the next reading. CPU uses consecutive aggregate counters and excludes idle and I/O wait. Duration measures the watcher pass in milliseconds. A pass over five seconds discards its login data and pauses optional work on the following pass. Beyond 90 seconds the watcher removes stale evidence and waits the normal minute before resuming. Captured firewall and nft output is capped at 64 KiB per read and UPnP at 16 KiB. The extra retained-state target is 0.25–0.5 MiB. Process and kernel peaks still need hardware measurement.

## Traffic monitoring

Each five-minute window measures three totals.

* WAN packets lost between priorities -11 and +1 on input and forwarding. Both observers include management guards at -10 and fw4 at 0. Earlier drops are invisible. This estimates drops and rejects. Other rules at the same priority and packets in flight can affect the count.
* Forwarded LAN-to-WAN packets classified as new by connection tracking. Retransmissions can count more than once.
* Forwarded LAN-to-WAN MiB. The router's own requests use the output path and are excluded.

Offloaded traffic can bypass these hooks. Compare interface statistics with and without offload in a lab before relying on the counts. The service does not change the offload setting. It cannot identify individual devices, detect every incident or inspect payloads.

Up to seven days of samples and 12 alerts stay in RAM. Restarting the process resets learning. Each UTC hour needs 12 previous-day samples in that hour. During learning, fixed floors trigger local alerts. Thereafter, WAN denials require 500 packets and five times the historical median. Outbound anomalies require 200 new-state packets or 100 MiB and four times the corresponding median. A review requires both outbound thresholds in two adjacent windows. Counter resets and telemetry gaps interrupt the streak.

## Optional ChatGPT plan access

The [open-source sign-in flow](https://developers.openai.com/siwc/token-sharing-open-source) requires an eligible account, explicit consent and model availability for this registration. The CLI never reads desktop Codex credentials or uses an API key. The router needs correct time, DNS and trusted CA certificates. Compromise of the router could expose the renewable session. Protect the owner-only account file in `/etc/perimeter-review`, exclude it from backups and never include it in an image.

1. After local commissioning, stop the service with `/etc/init.d/perimeter-review stop`. This releases its account lock.
2. From a trusted device, open a temporary SSH session with local forwarding. Replace the host with your gateway. Verify the SSH host key. The listener is loopback-only on both ends.

   ```sh
   ssh -o ExitOnForwardFailure=yes -L 127.0.0.1:1455:127.0.0.1:1455 root@GATEWAY
   ```

3. In that session run `perimeter-review login`. Open the printed URL in the browser on the same trusted device. Complete consent within four minutes. Check the terminal for success. Do not share the link, callback or account file.
4. Run `perimeter-review verify` to spend one review on **synthetic data**. This checks model availability and completed inference. A failed attempt consumes the same local cooldown. Never enable cloud mode without a successful verification.
5. To explicitly permit live aggregate reviews, run the commands below on the router. Close the SSH session afterward. The browser device can stay offline.

```sh
uci set perimeter.main.cloud='1'
uci commit perimeter
/etc/init.d/perimeter-review start
```

The only traffic data sent to the [Responses API](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference) are the three pairs of current and median counts. Account authentication and the gateway's public source address are visible to the provider. Requests use `store: false`. No tools are supplied. Treat each assessment as a suggestion to verify.

A persistent reservation spaces attempts by at least 12 hours, including verification and failures. This bounds request frequency. Actual plan usage varies. Check [ChatGPT usage](https://chatgpt.com/settings/usage) and account spending settings. Authorization or quota errors pause cloud analysis. Resolve the issue and sign in again to resume. Network failures leave local monitoring in place.

To disconnect, stop the service, run `perimeter-review logout`, set `perimeter.main.cloud` to `0`, commit the configuration and restart. If revocation fails, revoke the registration in ChatGPT settings. To retire the monitor, also disable and stop the service. Check that its table has disappeared and the fw4 policy is unchanged.

## Lab acceptance checks

Test boot without WAN, reconnection, firewall restart, time synchronization, corrupted state, power loss during a reservation and quota refusal. Verify that removing WAN access leaves local alerts available, that the review cooldown survives reboot and that stopping the service removes only its own table. Measure memory, CPU, free flash and forwarding throughput under sustained traffic before deploying on a live gateway.
