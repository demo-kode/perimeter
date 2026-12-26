# Offline checks

Run from the Perimeter repository root on Linux with Go 1.23 or newer, Bash, Node.js and Python 3. The DNS checks, collector tests and LuCI view use synthetic input.

```sh
bash lab/dns-test.sh
node lab/luci-test.cjs
python3 -B lab/test_package.py
python3 -B lab/test_segment_collector.py
python3 -B lab/test_watch.py
python3 -B lab/test_inbound.py
(cd src && go test ./... && go vet ./...)
```

The package suite runs the exporter from a temporary standalone tree and checks the exact 19 package inputs, link handling and excluded private files. It models the Makefile install paths and invokes `perimeter-setup` by name with synthetic devices and stubbed router commands. It checks refusals, cancellation, local setup, backup and service failures. An SDK build and installation on a router remain separate checks.

The watcher suite runs the packaged shell loop with synthetic resource counters, firewall settings, hook listings and authentication logs. It checks drift, reversion, gaps, numeric output and pressure backoff. Bash and local awk exercise the fixture logic. Device-specific BusyBox behavior, actual hook placement and router resource cost require separate verification.

The inbound suite runs the packaged observer with synthetic nft output and checks both rpcd ACL files and their install paths. It expects the sample grant only in the separate administrator write tier, with just file read access. The LuCI suite checks that a denied read removes previous rankings while aggregate charts remain visible. These offline checks cannot establish effective permissions from other installed ACLs. After separate approval, verify access with fresh administrator and reporter sessions.

The [Windows build and test guide](../windows-service/README.md#build-and-test-without-administration) covers the companion and the optional service.

## Dashboard preview

Run `node lab/preview-luci.cjs` from the repository root and open the printed HTML path in a browser. The preview uses simulated LuCI calls and a fixed sample clock. It requires no router connection. Rebuild it after editing the view.

Try **Settings changed**, **Resource pressure** and **Login activity**. Open **Technical details** to compare the synthetic evidence with the warning. Switching to **Typical traffic** restores the complete sample.

Check **Typical traffic** at 1366 and 360 CSS pixels. The separate one-minute observation shows 36 estimated blocks across five combinations of documentation addresses, protocols and destination ports. The long IPv6 address should stay fully visible, and ICMPv6 should have no port. Try **Incomplete breakdown**, **Access denied**, **No estimated blocks** and **Report stopped** to check that the rankings disappear while the charts remain available.

In **Typical traffic**, `192.0.2.41` appears on two ports. **Copy IPs** should give four unique addresses in display order, one per line. If clipboard access is unavailable, the same text should be selected in a read-only field. Switching to **Access denied** should remove the button and any manual copy text. The Node suite mocks clipboard writes.

Choose **Learning · 773 outbound packets** to see 46 MiB uploaded and 118 estimated inbound blocks. All three counts should appear in the charts with no traffic alert. **Older firmware · 820 outbound packets** should also stay quiet even though the sample report contains an old packet alert. Choose **Learning** to review two grouped high uploads and a separate inbound warning. Other scenarios cover typical traffic, a sustained upload spike, a DNS change, a stopped report and missing samples.

## Windows reporter test over private pipes

Use this check while the gateway is off limits. It runs the Windows companion's `Router` and `Journal` code against a synthetic HTTPS peer. It opens no network listener, runs no VM and displays no notifications. Each hidden Node.js peer receives a temporary key over a private pipe. No certificate installation or saved account is needed.

From the Perimeter repository root on Windows, use PowerShell 7, Node.js and the .NET 10 SDK. The launcher uses local dependency sources, a single build worker and below-normal priority. Start a dedicated PowerShell process so its settings remain local.

```powershell
pwsh -NoProfile -NonInteractive -File lab/windows-reporter/run.ps1
```

With only the .NET 8 SDK, append `-LabNet8` to build and run the same linked sources on .NET 8. Append `-LabNet8 -Runtime10` to execute that build on the .NET 10 Desktop runtime. This fallback does not compile the desktop app.

Expect `REPORTER_LAB_OK` after all peers exit. The test rejects a wrong pin and an expired certificate before sending HTTP, checks fresh sign-in after a malformed or denied session, and compares each login and status request with the expected RPC transcript. Three independent journals each produce one DNS warning. Repeated polls and a journal serialization round trip must stay quiet. Revoking PC2 produces one interruption while PC1 and PC3 each report recovery once.

This covers the decision to notify. Actual Windows delivery, latency and pairing with an OpenWrt HTTPS endpoint require separate testing.
