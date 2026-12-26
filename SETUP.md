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

Use a working OpenWrt 25.12 gateway with firewall4, ca-bundle, sufficient free storage and RAM, and a trusted wired management connection. Install LuCI if you want the dashboard. This plugin leaves WAN, DHCP, Wi-Fi, forwarding and firewall policy in place. It ships no firmware or SDK. This repository provides [maintainer build instructions](README.md#build-and-test) and no public binary feed.

Connect with `ssh root@GATEWAY`, substituting the gateway's LAN address. Verify its host key against a trusted record or console. Run the following on the router and stop if there are pending UCI or LuCI edits.

```sh
ubus call system board
apk --print-arch
df -h /overlay /tmp
uci changes
ifstatus wan
ifstatus lan
```

For a fresh install, use only the router's trusted feeds matching its exact release and architecture. Install dependencies first. The inbound monitor uses `stat -c` for ownership checks, which a stock BusyBox build can lack. Stop on any error.

```sh
apk update &&
    apk add firewall4 ca-bundle coreutils-stat &&
    stat -c '%u' /tmp
```

Obtain the matching, individually signed APK and its signer's **public** PEM key. Obtain the SHA-256 digest of that exact public key file from the maintainer through a separate authenticated channel. On the router, create a fresh private directory. Stop if either directory already exists or creation fails.

```sh
mkdir -m 700 /tmp/perimeter-install &&
    mkdir -m 700 /tmp/perimeter-install/keys
```

From your computer, substitute the actual absolute file paths and verified gateway address. Copy only these two files. The setup command is in the APK.

```sh
scp -O "/path/to/perimeter-review.apk" "root@GATEWAY:/tmp/perimeter-install/perimeter.apk" &&
    scp -O "/path/to/public-key.pem" "root@GATEWAY:/tmp/perimeter-install/keys/public-key.pem"
```

Back on the router, replace the placeholder with the independently verified 64-character lowercase digest. Keep only that public key in the temporary key directory. APK resolves the key directory from its root, so use the absolute path shown. The following commands limit trust to this invocation and stop before installation if either check fails.

```sh
expected='REPLACE_WITH_TRUSTED_SHA256'
printf '%s  %s\n' "$expected" "/tmp/perimeter-install/keys/public-key.pem" | sha256sum -c - &&
    apk --keys-dir "/tmp/perimeter-install/keys" verify "/tmp/perimeter-install/perimeter.apk" &&
    apk --keys-dir "/tmp/perimeter-install/keys" --no-network add "/tmp/perimeter-install/perimeter.apk" &&
    command -v perimeter-setup
```

Continue to [guided setup](#guided-first-setup) only on success. Never bypass verification or add the key to the global trust store. The temporary files disappear on reboot. See [stop, restore or remove](#stop-or-restore) to undo installation.

For an upgrade, first back up `/etc/config/perimeter` privately, record startup and cloud settings, and check the release notes. Package changes may restart monitoring and reset RAM learning. Check for configuration conflicts, retained settings and a fresh heartbeat afterward. Avoid running first setup over an existing monitor. Use [manual configuration](#manual-configuration) to change devices.

### Choose devices

Use the value of **l3_device** for each connected network. For example, `ifstatus wan` might report `pppoe-wan` and `ifstatus lan` might report `br-lan`. If a network has another name, run `ifstatus NAME`. Check `ip link show` and `ip route show default` if unsure. Wait for connectivity if the fields are missing. Use one WAN. For another routed LAN, use its bridge name once. Omit individual ports belonging to that bridge.

## Guided first setup

Run the packaged command as root in the router shell.

```sh
perimeter-setup
```

1. Check the suggested WAN and primary LAN names against **l3_device**. Press Enter to accept each or type the correct device.
2. Enter additional LAN devices separated by spaces. Leave blank for a single LAN.
3. Review the summary. Press Enter to cancel or type `ENABLE` to save, enable startup and start local monitoring. Note the printed backup path. The script refuses pending edits, an active monitor, cloud mode, either occupied passive table, unreadable firewall state, and missing or duplicate devices. It leaves DNS approval to you.
4. Continue with [verification](#verify-operation) and [DNS approval](#approve-dns). Skip the manual configuration below.

## Manual configuration

Use this path for an existing installation or in place of the script. The file is `/etc/config/perimeter`. All options belong to the `config monitor 'main'` section. UCI names start with `perimeter.main.`.

| Option | Fresh default | Meaning |
| --- | --- | --- |
| `enabled` | `0` | `1` starts the collector, DNS watcher and analyst when the service starts. Boot startup is a separate switch. |
| `cloud` | `0` | `0` keeps reviews off. `1` starts the optional reviewer and requires [separate authorization](README.md#optional-chatgpt-plan-access). |
| `wan` | empty | One upstream Linux device, required for monitoring. |
| `lan` | `br-lan` | One primary internal Linux device. |
| `extra_lans` | absent | Space-separated additional internal devices. All LANs contribute to the same totals. |

Device names must be unique across all three settings, 1–15 characters, using letters, numbers, dots, underscores or hyphens. Use existing interfaces only. The service reserves the nftables tables `inet perimeter_review` and `inet perimeter_inbound`. Check both names are free before first use.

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
nft list tables
cat /var/run/perimeter-review/public/status.json
```

Run the last command again after about 25 seconds. Check that `Heartbeat` advances, `JournalOK` is true and `Cloud` is `disabled` for local-only operation. Expect a new traffic window after about five minutes. Initial `resynchronizing` is normal. A new DNS sensor should show `unarmed` until approved.

Look for both passive tables and `inet fw4`. Stock firewall4 can report limited coverage because the optional wired management and isolation guards are absent. The plugin observes existing rules and installs only passive counters and sampling. It does not create those guards or certify firewall safety. Check the [coverage limits](README.md#reading-the-dashboard) before interpreting warnings. If the LuCI entry is missing, sign out and back in and refresh the page.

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

Finish any pending edits first. To stop collection now and at startup, run these commands on the router. Stop on any error.

```sh
/etc/init.d/perimeter-review stop
/etc/init.d/perimeter-review disable
uci set perimeter.main.enabled='0'
uci commit perimeter
```

To restore a saved configuration before reboot, stop the service, confirm no pending edits, and copy the printed backup path back to `/etc/config/perimeter` using `cp`. Check `uci show perimeter` before restarting. Restore the previous startup choice with `enable` or `disable` and run `/etc/init.d/perimeter-review start` if it was running. The configuration backup excludes the DNS baseline, account and history.

After stopping, both passive tables should disappear and `nft list table inet fw4` should still succeed. To uninstall, first [disconnect any optional account](README.md#optional-chatgpt-plan-access) and save any settings you need. Review dependencies with `apk --simulate del perimeter-review` before running `apk del perimeter-review`. Removal can leave `/etc/config/perimeter`, `/etc/perimeter-dns.baseline`, DNS history under `/etc/perimeter-events/`, private session data under `/etc/perimeter-review/` and the `perimeter` and `perisense` service accounts and groups. Keep any remaining data private. Check ownership and other uses before deciding whether to remove these separately.

On Windows, **Stop monitoring**, **Pause router** and **Forget router** have separate effects. See [Windows controls and removal](windows/README.md#quiet-installation-on-one-pc).

## Keep private data out of Git

Use the router and the app for real settings. Keep backups, tokens, pins, profiles and diagnostics private. The build cache and recovery directories, Windows build output and local profiles are ignored. Ignored files still exist on disk. Never share a worktree ZIP or force-add ignored files. Review `git status --short --untracked-files=all`, the staged diff and your Git author identity before publishing.
