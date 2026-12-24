# Perimeter

Perimeter is an optional OpenWrt package with a LuCI dashboard. It checks for DNS configuration changes and unusual traffic volumes. You can also run the [Windows companion](windows/README.md) independently or pair it with a router. The [optional Windows service](windows-service/README.md) adds live process events.

Start with [local setup](SETUP.md). Local checks work without a cloud account. The router and PC each have their own opt-in AI review settings.

This experimental package runs on the gateway and defaults to disabled. Root helpers collect nftables counters and compare DNS settings locally. The unprivileged `perisense` process publishes reports. Only the optional `perimeter` worker can read the ChatGPT session as a service user. It requests reviews for sustained traffic anomalies through a single-slot queue. No review can change firewall policy.

## Build and test

The package lives at the root of this repository. Use a separate OpenWrt build tree or SDK matching your firmware and target. Install the standard packages feed with Go support and the firewall4 and ca-bundle dependencies. The package targets OpenWrt 25.12.7.

From this repository on Linux, set `OPENWRT` to that prepared build directory. The example creates a new package directory and stops if it already exists. Only the Makefile, router files and Go source enter the OpenWrt build.

```sh
(
    set -eu
    dest="${OPENWRT:?Set OPENWRT to the prepared build directory}/package/perimeter-review"
    mkdir "$dest"
    cp -R Makefile files src "$dest/"
    cd "$OPENWRT"
    make menuconfig
    # Select Network -> perimeter-review as a module (M) and save.
    make package/perimeter-review/compile V=s
)
```

See [offline tests](lab/README.md) and the [Windows service build](windows-service/README.md#build-and-test-without-administration).

For a host test and a standalone cross-build with Go 1.23 or newer, run the following inside this package's `src` directory.

```sh
go test ./...
GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 go vet ./...
GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /tmp/perimeter-review .
```

The standalone executable requires the package files and service account. Never flash it as firmware. Verify the physical router model, board revision, image size, working stock recovery method and wired access before considering any firmware installation. Use a supported stable OpenWrt release and matching feeds for deployment. A checkout based on main is for development.

## Local-only commissioning

Use [guided setup](SETUP.md#guided-first-setup) for a fresh installation or [manual configuration](SETUP.md#manual-configuration) to change devices on a running gateway. Both paths cover single and multiple LANs, boot startup, status checks and rollback. Review the DNS baseline separately after confirming connectivity.

The collector measures outbound traffic on the selected LAN devices together. IPv4 and IPv6 share counters when they traverse those devices. A missing device suspends counter snapshots until it returns. The LuCI view under **Status → Perimeter review** inherits the router's management access rules. Keep access limited to trusted networks.

## DNS integrity

On the lab gateway, verify the selected DNS and DHCP settings and active resolvers through a trusted console. Wait for normal WAN connectivity and resolve any pending UCI edits first. Run `/usr/libexec/perimeter-dns approve` as root only after confirming the configuration. Check that the dashboard changes from **Awaiting approval** to **Matches the approved baseline**. After a planned change, inspect the new values before explicitly approving again. Never approve an unexplained warning.

The helper compares selected fields in `uci show dhcp` and `uci show network` (including staged edits) and nameservers in `/tmp/resolv.conf.d/resolv.conf.auto` every two seconds. The two hashes stay in the root-only `/etc/perimeter-dns.baseline`. The analyst receives a classification only. Loss of the resolver file counts as an empty upstream list so local checks continue offline. Lease changes, list reordering and unrelated DHCP options can also trigger warnings. This check cannot verify DNS responses, every client resolver, actual IPv6 advertisements or a gateway compromised at root.

Reports carry a 20-second heartbeat and update immediately on observed transitions. A watcher reading older than six seconds is unavailable. The last 16 DNS transitions and an overflow count are kept in `/etc/perimeter-events/history.json`. The first incident is saved immediately. Later writes are coalesced for up to one minute so abrupt shutdown can lose recent changes. Event storage faults appear separately. Restarting the analyst resets its stream and sequence. A router reboot changes the boot ID too. DNS events never trigger cloud review.

## Traffic monitoring

Each five-minute window measures three totals.

* WAN packets lost between input and forward hooks immediately before and after the standard filter priority. This estimates drops and rejects. Other rules at the same priority and packets in flight can affect the count.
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
