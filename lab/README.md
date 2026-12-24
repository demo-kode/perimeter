# Offline checks

Run from the Perimeter repository root on Linux with Go 1.23 or newer, Bash, Node.js and Python 3. The DNS checks, collector tests and LuCI view use synthetic input.

```sh
bash lab/dns-test.sh
node lab/luci-test.cjs
python3 -B lab/test_segment_collector.py
(cd src && go test ./... && go vet ./...)
```

The [Windows build and test guide](../windows-service/README.md#build-and-test-without-administration) covers the companion and the optional service.

## Windows reporter test over private pipes

Use this check while the gateway is off limits. It runs the Windows companion's `Router` and `Journal` code against a synthetic HTTPS peer. It opens no network listener, runs no VM and displays no notifications. Each hidden Node.js peer receives a temporary key over a private pipe. No certificate installation or saved account is needed.

From the Perimeter repository root on Windows, use PowerShell 7, Node.js and the .NET 10 SDK. The launcher uses local dependency sources, a single build worker and below-normal priority. Start a dedicated PowerShell process so its settings remain local.

```powershell
pwsh -NoProfile -NonInteractive -File lab/windows-reporter/run.ps1
```

With only the .NET 8 SDK, append `-LabNet8` to build and run the same linked sources on .NET 8. Append `-LabNet8 -Runtime10` to execute that build on the .NET 10 Desktop runtime. This fallback does not compile the desktop app.

Expect `REPORTER_LAB_OK` after all peers exit. The test rejects a wrong pin and an expired certificate before sending HTTP, checks fresh sign-in after a malformed or denied session, and compares each login and status request with the expected RPC transcript. Three independent journals each produce one DNS warning. Repeated polls and a journal serialization round trip must stay quiet. Revoking PC2 produces one interruption while PC1 and PC3 each report recovery once.

This covers the decision to notify. Actual Windows delivery, latency and pairing with an OpenWrt HTTPS endpoint require separate testing.
