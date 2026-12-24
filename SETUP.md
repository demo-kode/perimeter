# Configure Perimeter

Perimeter can monitor an OpenWrt gateway, a Windows PC, or both. Local monitoring needs no AI account, API key, subscription, VM or chat session. The router collects aggregate traffic counts and watches for DNS changes. The optional PC app also monitors Windows events. Neither component automatically blocks traffic.

| What you want | Where to start |
| --- | --- |
| Check an existing gateway without changing it | [Verify operation](#verify-operation) |
| Set up a gateway for the first time | [Prepare the gateway](#prepare-the-gateway) |
| Change interfaces or turn off cloud review | [Manual configuration](#manual-configuration) |
| Monitor a PC or display router reports on Windows | [Windows](#windows) |
| Undo a change | [Stop or restore](#stop-or-restore) |

## Prepare the gateway

Use a working OpenWrt router with firewall4, a trusted wired management connection and the `perimeter-review` package. The package targets OpenWrt 25.12.7. This guide leaves the router's WAN, DHCP, Wi-Fi, forwarding and firewall policy in place. Router migration and network segmentation are outside the scope of this package.

1. Find the router's LAN address. On Windows, run `ipconfig` and look for **Default Gateway** on the wired adapter. Confirm it is the managed router. Replace `GATEWAY` in commands with that address.
2. From a terminal run `ssh root@GATEWAY`. Verify the host key against a trusted record or console. Stop on an unexplained mismatch. Run the following checks **on the router**.

```sh
ubus call system board
test -x /etc/init.d/perimeter-review && uci show perimeter
uci changes
ifstatus wan
ifstatus lan
```

If the service or configuration is missing, install a trusted build for the exact release and architecture first. This fork supplies [build instructions](README.md#build-and-test). It does not publish a package feed. For a locally signed APK on the lab release, copy the APK and its independently verified signing public key to a private directory on the router. From that directory, put the trusted key alone in a `keys` subdirectory and name the APK `perimeter.apk`. With dependencies installed, run `apk --keys-dir ./keys verify ./perimeter.apk` and only on success run `apk --keys-dir ./keys --no-network add ./perimeter.apk`. Stop on errors and recheck the service. Never bypass signature checks or use an x86 test package on another architecture.

If `uci changes` prints anything, finish or discard those edits through their original interface first. Do not edit LuCI and the terminal at the same time. If monitoring is already enabled, go to [verification](#verify-operation). A restart clears in-memory traffic learning.

### Choose devices

Use the value of **l3_device** for each connected network. For example, `ifstatus wan` might report `pppoe-wan` and `ifstatus lan` might report `br-lan`. If a network has another name, run `ifstatus NAME`. Check `ip link show` and `ip route show default` if unsure. Wait for connectivity if the fields are missing. Use one WAN. For another routed LAN, use its bridge name once. Omit individual ports belonging to that bridge.

## Guided first setup

From the [package folder](.) **on your PC**, copy the [setup script](configure-local.sh) from a trusted checkout. The script is separate from the APK. Use a new private directory in router RAM. Run one command at a time and stop on any error, including an existing directory.

```sh
ssh root@GATEWAY 'mkdir -m 700 /tmp/perimeter-setup'
scp -O configure-local.sh root@GATEWAY:/tmp/perimeter-setup/
ssh -t root@GATEWAY 'sh /tmp/perimeter-setup/configure-local.sh'
```

1. Check the suggested WAN and primary LAN names against **l3_device**. Press Enter to accept each or type the correct device.
2. Enter additional LAN devices separated by spaces. Leave blank for a single LAN.
3. Review the summary. Press Enter to cancel or type `ENABLE` to save, enable startup and start local monitoring. Note the printed backup path. The script refuses pending edits, an active monitor, cloud mode, an occupied table, and missing or duplicate devices. It leaves DNS approval to you.
4. Return to the router SSH shell for [verification](#verify-operation) and [DNS approval](#approve-dns). Skip the manual configuration below.

## Manual configuration

Use this path for an existing installation or in place of the script. The file is `/etc/config/perimeter`. All options belong to the `config monitor 'main'` section. UCI names start with `perimeter.main.`.

| Option | Fresh default | Meaning |
| --- | --- | --- |
| `enabled` | `0` | `1` starts the collector, DNS watcher and analyst when the service starts. Boot startup is a separate switch. |
| `cloud` | `0` | `0` keeps reviews off. `1` starts the optional reviewer and requires [separate authorization](README.md#optional-chatgpt-plan-access). |
| `wan` | empty | One upstream Linux device, required for monitoring. |
| `lan` | `br-lan` | One primary internal Linux device. |
| `extra_lans` | absent | Space-separated additional internal devices. All LANs contribute to the same totals. |

Device names must be unique across all three settings, 1–15 characters, using letters, numbers, dots, underscores or hyphens. Use existing interfaces only. The service reserves the nftables table `inet perimeter_review`.

On the router check `uci changes` is empty and save the current settings before editing. Record whether `/etc/init.d/perimeter-review enabled` succeeds so you can restore boot behavior.

```sh
(umask 077 && backup=$(mktemp /tmp/perimeter-before.XXXXXX) && cp /etc/config/perimeter "$backup" && echo "$backup")
```

Stop if no backup path prints. Keep that path privately until verified. Replace both sample names below. This example selects **local-only** mode. For an interface-only change that keeps an existing review setting, omit the `cloud` line.

```sh
uci set perimeter.main.wan='pppoe-wan'
uci set perimeter.main.lan='br-lan'
uci set perimeter.main.enabled='1'
uci set perimeter.main.cloud='0'
```

For extra networks use, for example, `uci set perimeter.main.extra_lans='br-iot br-guest'` only if both exist. To remove a previously configured list use `uci delete perimeter.main.extra_lans`. Review `uci changes perimeter`. If incorrect, cancel your pending edits with `uci revert perimeter`. Otherwise apply them.

```sh
uci commit perimeter && /etc/init.d/perimeter-review enable && /etc/init.d/perimeter-review restart
```

Turning off review stops the worker after restart. To also revoke an existing account, follow the [disconnect instructions](README.md#optional-chatgpt-plan-access). Local operation never requires signing in.

## Verify operation

Open **Status → Perimeter review** in LuCI or use the following in the router shell. The LuCI view displays information only.

```sh
/etc/init.d/perimeter-review enabled && echo 'Startup enabled'
/etc/init.d/perimeter-review status
nft list table inet perimeter_review
cat /var/run/perimeter-review/public/status.json
```

Run the last command again after about 25 seconds. Check that `Heartbeat` advances, `JournalOK` is true and `Cloud` is `disabled` for local-only operation. Expect a new traffic window after about five minutes. Initial `resynchronizing` is normal. A new DNS sensor should show `unarmed` until approved.

## Approve DNS

With the WAN up, compare the expected provider or custom DNS addresses against the current settings. In LuCI check **Network → Interfaces** and **Network → DHCP and DNS**. In the router shell inspect the following locally. These commands can reveal network details.

```sh
uci changes
uci show dhcp
uci show network | grep -E '\.(dns|peerdns|dns_metric|dns_search)='
cat /tmp/resolv.conf.d/resolv.conf.auto
```

Only when all settings and active resolvers are understood and no edits are pending, run `/usr/libexec/perimeter-dns approve`. Within a few seconds expect `DNS` to become `ok` or **Matches the approved baseline**. Repeat this review after intentional changes. Approval replaces the old baseline. Never approve an unexplained change to silence a warning.

## Windows

For Windows only, use the [local installer](windows/README.md#quiet-installation-on-one-pc) or open the app and choose **This PC → Enable monitoring**. Leave **Settings → Codex review on this PC** unchecked. Enable notifications and use **Test notification**. The tray app must keep running. Enable **Start with Windows** if wanted.

To also view the gateway, [create a read-only reporter and verify the certificate](windows/README.md#connect-an-openwrt-test-gateway). Create one login per PC. Select **Router → Connect router** and enter your router's private IPv4 address, certificate SHA-256 fingerprint, reporter username and reporter password. Never use the administrator login. Look for an advancing heartbeat and matching DNS state. Router and PC review settings are independent.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| No readings or missing heartbeat | Verify the router clock, service status and `logread -e perimeter`. Check the status file twice. A stale file can remain after shutdown. |
| Telemetry unavailable or flat counts | Recheck each device, including extra LANs, and the nft table. A missing interface pauses snapshots. Offloaded traffic may bypass counters. |
| DNS shows `policy`, `upstream` or `both` | Check DHCP and DNS settings, actual WAN lease and upstream resolvers. Investigate unexpected edits before approval. |
| Sensor unavailable or journal error | Check `logread`, free space with `df -h` and the DNS watcher. Preserve event history while investigating. |
| PC cannot connect | Check LAN access, both clocks, HTTPS port 443, certificate pin, reporter credentials and permissions. Keep management off the WAN. |

## Stop or restore

To stop collection now and at startup, run the following on the router.

```sh
/etc/init.d/perimeter-review stop
/etc/init.d/perimeter-review disable
uci set perimeter.main.enabled='0'
uci commit perimeter
```

To restore a saved configuration before reboot, stop the service, confirm no pending edits, and copy the printed backup path back to `/etc/config/perimeter` using `cp`. Check `uci show perimeter` before restarting. Restore the previous startup choice with `enable` or `disable` and run `/etc/init.d/perimeter-review start` if it was running. The configuration backup excludes the DNS baseline, account and history.

After stopping, the monitor table should disappear and `nft list table inet fw4` should still succeed. On Windows, **Stop monitoring**, **Pause router** and **Forget router** have separate effects. See [Windows controls and removal](windows/README.md#quiet-installation-on-one-pc).

## Keep private data out of Git

Use the router and the app for real settings. Keep backups, tokens, pins, profiles and diagnostics private. The build cache and recovery directories, Windows build output and local profiles are ignored. Ignored files still exist on disk. Never share a worktree ZIP or force-add ignored files. Review `git status --short --untracked-files=all`, the staged diff and your Git author identity before publishing.
