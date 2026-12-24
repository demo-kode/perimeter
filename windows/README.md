# Perimeter for Windows

Perimeter is a per-user tray app. **This PC** monitors Windows when you opt in. **Router** reads reports from a paired OpenWrt gateway that keeps working while Windows sleeps. Each PC can separately enable AI review with web lookup and Microsoft security update checks. Both options default to off. The app cannot grant remote access, end a session, install patches or change firewall policy.

## Try it without a router

Open **Preview sample** in the unpaired app to see fictional Windows incidents. Choose **Exit preview** before enabling real checks. The [offline browser demo](companion-demo.html) uses a separate set of sample incidents and simulates notifications. It has no device access. The screenshots from the self-test show the Windows interface.

In the activity list, the icon identifies the event type. The text below each title gives its priority or review status. Mint highlights the selected event. Expand **Technical details** to read the evidence.

1. Extract the Windows x64 release into a permanent folder and run `Perimeter.exe`. It requires the .NET 10 Windows Desktop Runtime for x64. This development build is unsigned. See `dns.png` for a simulated warning.
2. Select **This PC → Enable monitoring** and confirm. No router or administrator account is required. Click **Settings → Test notification** to check Windows notification permissions. Opening a preview leaves any previously enabled checks running.
3. Close the window to keep the app in the notification area. Left-click the shield to reopen. Right-click it for **Start with Windows** or **Exit**. Startup is off by default. It uses the current user's Run entry and takes effect at sign-in. Disable it before moving or deleting the executable.

Windows decides whether tray notifications appear as banners and how long they remain visible. Check Windows notification settings and Do Not Disturb if the test is silent. The tray app runs as a standard user.

**Daily report → Source details** shows **Snapshots only** by default. Normal startup avoids WMI process subscriptions, even with the [optional process-start service](../windows-service/README.md) installed. Keep this default on PCs affected by WMI memory growth. The explicit `--live-process-starts` switch allows a single service connection attempt for that launch. A disconnect or sensor restart returns to snapshots. Keep the companion and Codex under the normal Windows account.

### Checking WMI memory

Run `./Get-WmiHealth.ps1` in PowerShell for one local reading. To check the period since a previous reading, run `./Get-WmiHealth.ps1 -Since $previous.SampleUtc` after saving the first result in `$previous`. Compare private memory only within the same Winmgmt host PID. A shared service host can include other services.

The event counts cover all WMI clients and hosts in the requested window, subject to log retention and a cap of 2,048 matching events. Quota counts use the English event reason. A cancellation can result from existing memory pressure. The latest system exhaustion time can also reflect unrelated processes. The script uses Windows event logs and the service manager without starting the optional service or subscribing to WMI.

## Quiet installation on one PC

From this directory, use a separate 64-bit PowerShell 7 process. This command opts into local Windows monitoring only. It leaves Codex reviews, router pairing, automatic startup, extended auditing and update scans off. See [optional validation](#optional-validation-on-each-pc) before considering the separate `-EnableCodexReview` switch.

```powershell
pwsh -NoProfile -NonInteractive -File ./Install-Local.ps1 -EnableMonitoring
```

Use the .NET 10 SDK, or append `-Sdk8` with the .NET 8 SDK and .NET 10 Desktop runtime installed. The installer uses local build inputs, runs the offline self-test and refuses to replace an existing installation. It starts `.artifacts/HomePC/Perimeter.exe` with `--quiet --verify-start`. Left-click the shield to open reports.

Select **Settings → Show Windows notifications** or right-click the shield and clear **Mute notifications** to allow banners. Both controls update together. Perimeter saves your choice locally using Windows DPAPI for your account. Monitoring continues while muted.

From the Windows project directory, run `.\.artifacts\HomePC\Perimeter.exe --tray` for a normal tray launch. Notifications default to on and follow your saved choice. Adding `--quiet` starts muted without changing that choice. If Perimeter is already running, use either control to unmute it.

Run `./Get-StartupCheck.ps1` to read the last encrypted startup sample. Check the sample time. It refreshes roughly every ten seconds for the first four minutes only. Use **Daily report → Source details** for current coverage after that. The app stays active until exit or sign-out. Relaunch `Perimeter.exe` from the same folder to resume.

The `Perimeter.portable` marker keeps this installation's encrypted per-user settings and history in `HomePC/Data`. Keep the whole folder private. Removing the worktree removes the portable app. If you installed the optional service, [remove it separately](../windows-service/README.md#remove) before deleting the worktree. To uninstall the app, turn off **Start with Windows** if previously selected, choose **Exit**, then remove the portable folder if you no longer need its history.

## What Windows checks

| Source | Timing and interpretation |
|---|---|
| Remote support | Checks the signed-in session at start. Snapshots every two seconds can miss short processes. The opt-in service uses [WMI process events](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/krnlprov/win32-processstarttrace) with 10-second reconciliation while connected. Rules cover selected ScreenConnect, AnyDesk, TeamViewer, Quick Assist, RustDesk, Splashtop, UltraViewer, Chrome Remote Desktop, RemotePC, GoToAssist and LogMeIn names and product metadata. |
| Services and startup | Compares readable Windows service registrations, Run and RunOnce keys in both registry views, and user and common Startup folder entries every 30 seconds. The first snapshot establishes a comparison point. A new registration differs from restarting a service. Names are visible in memory for this session only. Driver services, transient entries between scans, and inaccessible locations can be missed. |
| Settings | Compares local DNS and proxy settings, Remote Desktop configuration, active firewall profiles and inbound allow rules every 30 seconds. Benign updates, VPNs and network changes can generate notices. |
| System health | At activation, reads up to 128 recent matching records per System and Application log from the past day, then checks roughly every two seconds. Critical events and selected storage, hardware, shutdown and low virtual memory events enter the review queue straight away. Other errors enter after three matching observations in 15 minutes. Event 2004 can show the largest recorded process commit and PID. A large allocation alone cannot identify a leak or which service in a shared process was responsible. |
| Other event logs | Watches new service installations, task registrations and edits, Defender detections and real-time protection disablement when readable. Check the source and time in Event Viewer. A readable log can be empty if auditing is off. |
| Optional additional checks | With the extra checkbox enabled, reads Security and existing [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) logs where available, plus five-minute scheduled task and local Administrators comparisons. Highlights remote interactive logons and five type 10 failures from the same recorded source within two minutes. No audit settings, drivers or permissions are changed. |

The app treats names and metadata as tentative matches. Offline signature trust does not establish consent. For Sysmon, process creation and initiated connection events must be available and match by process GUID, session and observed process lifetime within two minutes. The app can flag a connection but cannot confirm interactive control. It can miss renamed, protected, very short-lived or unrecognized tools. The router tab supplies independent context only.

**This PC** opens on **Warnings**. A Windows finding needs a current AI assessment of **Warning** or **High priority** to count toward the badge, show advice or trigger a finding notification. **Pending AI** includes unreviewed groups, including when review is off or unavailable. **Likely normal** and **Inconclusive** remain available in their own filters. **All activity** includes information and past decisions. Router alerts and daily reminders operate independently.

**Health checked** shows reviewed reports that a recent local reading keeps out of Warnings. Each report keeps its evidence, reference and original AI assessment. High-priority AI verdicts always remain warnings.

* A failed attempt to report Defender as **ON** can stay quiet while Defender reports normal mode, active antivirus and real-time protection, and current signatures. This includes identical repeats. Reporting itself may still be broken. Failed **OFF** reports stay visible as warnings if the AI flags them.
* Low virtual memory reports can stay quiet only if they predate the current boot by more than a minute and system commit is below 75% of its limit. New memory pressure during this boot still warrants attention.

With monitoring and AI review enabled, Perimeter checks relevant assessments at startup, after applicable reviews and every 30 minutes while needed. Readings stay in memory on this PC, never enter the AI prompt and expire after 30 minutes. An unavailable or stale reading cannot silence a warning. The checks use no continuous process-start subscription.

Select an activity to see the affected executable, PID, path or service when available. Some events identify only the provider or Windows setting. **Technical details** lists the evidence and event references. Snapshot identities last for the session. After restart Perimeter can restore details from an exact matching event or service registration.

**History** expands a recurring incident. Choose a dated report to see its own assessment, reference and evidence. A report can cover multiple events in a 15-minute window. Counts include events beyond the eight retained evidence samples per report. The warning badge and daily report show the number of incidents. The health total counts observed events.

* Defender status reporting failures group by the state Windows tried to report. Low-memory reports require the same PID and exact process creation time. Service failures require the same service name and event ID. Different priorities and review outcomes stay separate.
* **Mark all reviewed** and **All expected** affect the listed reports together. Use **All activity → Undo review** to reverse that decision. Other incidents keep their own status.
* Identical repetitions of a Defender status reporting failure keep the current assessment within a report. For a later matching report, Perimeter can reuse a sourced AI warning for up to 24 hours from the original review attempt. A reused result is labeled **Prior AI review** and adds no repeat notification. A state or severity change requires a fresh review. Other issue types still receive independent assessments even when grouped for display.

**New service** shows the service name and registered executable path. Expand **Technical details** for each source and up to 20 new or modified registrations per inventory scan. System event 7045 can report a display name while the registry uses the service key name. The path reflects the registration, including any environment variables. Unquoted paths can be ambiguous. Check **Raw details** for the original command. The companion keeps these names and paths in memory. After restart it checks the exact Windows record or matches a saved fingerprint against the current inventory. Missing records and changed registrations can leave details unavailable.

**Daily report** shows activity, open incidents, minutes with successful app snapshots, gaps and readable feeds. A reminder appears approximately every 24 hours while monitoring runs. Open **Source details** for individual checks and their timestamps. **Settings → Stop monitoring** stops local collection. **Settings → Clear history** deletes the Windows journal and baselines separately from the router account. If still enabled, collection restarts and recent health records can be read again. **Router → Pause router** stops polling independently.

The Windows journal uses per-user DPAPI, with at most 250 incident groups over seven days. Age pruning runs while open and at startup. Current comparison digests and consent settings persist until cleared or changed. Live service and startup labels are omitted from disk. Raw log messages, executable paths, command lines and IP addresses are excluded from the journal. Local monitoring ends at sign-out or exit. A missing or disabled feed is a visibility gap.

## Optional validation on each PC

1. **Codex review on this PC.** Use the official Windows CLI at `%LOCALAPPDATA%\Programs\OpenAI\Codex\bin\codex.exe`. Sign into that PC's CLI with ChatGPT and verify with `codex login status`. You can use your own eligible subscription across your devices or another authorized sign-in on another PC. Each person uses their own account. Never copy a router token, CLI session or API key. [Codex authentication](https://developers.openai.com/codex/auth/) explains subscription access. Workspace restrictions, quota and model availability apply.
2. **Enable monitoring** and select **Settings → AI review and web lookup before Windows warnings**. Confirm the new scope even if you used the earlier review option. A fresh install with `-EnableMonitoring -EnableCodexReview` opts in during setup. The signed-in CLI uses your plan and internet access. The summary includes a fixed category, priority, counts, evidence flags, signature status, folder type and, when available, an event ID, KB number or recognized public product or component label. Search terms use the public topic and category. PIDs, private names, full paths, raw logs, account and device names and commands stay local.
3. **Check the result** on the selected incident. Perimeter checks for a completed web search matching the topic and requires an HTTPS reference on an allowed Microsoft or vendor domain for a warning or likely normal result. An inconclusive result stays quiet. These checks cannot establish that the page supports the verdict. The ephemeral CLI session requests read-only access with shell tools, apps, hooks and subagents disabled. Model output cannot execute actions.
4. **Check Daily report → Source details** for review status. The app considers up to eight groups per batch, prioritizing the least recently attempted and then higher priority. Each PC allows up to 48 attempts per rolling 24 hours, at least 30 minutes apart, including failures. Empty queues and local health checks use no attempts. Retries, quota limits, missing sign-in, timeouts and unavailable searches can delay or prevent warnings, even for critical events. Groups can expire at seven days or when the journal exceeds 250 groups. The router uses its own budget.

### What changes after an inconclusive review

Perimeter retries an open inconclusive group when it can supply more evidence, subject to the same limits. Unchanged warnings, likely normal results and manual decisions stand. The app can recover a Security Center event from its exact Windows log reference and recover service or startup change counts from older summaries. An older scheduled-task comparison stored only a combined fingerprint, so Perimeter cannot reconstruct individual edits from it.

* **Defender status**. For recognized Application log SecurityCenter events with ID 16, the review identifies the failed attempt to publish an ON or OFF status. Check Windows Security for the actual state.
* **Scheduled tasks**. The first extended scan establishes a baseline. Later comparisons count added, edited and removed tasks. They distinguish action edits from other edits and count added or edited tasks inside and outside the Windows scheduler folder. Folder location alone cannot establish the publisher. Registration date changes alone are ignored. Names are available locally for added and edited tasks during the session. Only fingerprints are stored for comparisons.
* **Inbound firewall rules**. The first scan establishes a baseline for active inbound allow rules. Later reviews distinguish additions, edits and removals from changes to firewall profiles or status. DNS and proxy changes have separate review topics.

The AI receives fixed operation labels, counts and broad folder categories. Task names, action definitions, rule contents, hashes, DNS addresses and binary event data stay on the PC. An inconclusive review can explain whether documentation, local context or conflicting evidence prevented a decision.

## Microsoft CVE checks

Enable **Settings → Microsoft CVE checks** and local monitoring for an initial check and a daily recheck. **Check updates now** requests a refresh. The configured [Windows Update service](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-search) assesses applicable missing updates. Perimeter downloads the current and previous monthly [Microsoft security advisories](https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API) without appending PC inventory to the requests. Matching happens locally.

The **Windows CVEs** filter groups matches by KB. A match requires the exact supported Windows product, release and architecture in the vendor affected list, a listed security fix on the same build train above the installed revision, and that KB offered as missing by Windows Update. A pending restart, inaccessible provider or ambiguous product limits coverage. The daily report shows the last check. Check the installed build again after updating. A match can disappear after supersedence without proving the earlier fix was installed.

Scope is recent Windows 10/11 x64 client OS advisories for recognized editions. Third-party apps, Office, firmware, older catalogs, optional feature prerequisites and superseding packages without the same KB are outside this check. A match identifies a missing applicable fix. It cannot prove an attack would succeed. Zero matches cannot establish that all software is secure.

## Sensitive evidence

Use **This PC → Technical details → Raw details** on an incident and confirm to view local evidence. Perimeter reads the original event XML on demand and checks its channel, record number, event ID and timestamp. Older, cleared or inaccessible records may be unavailable. The encrypted history stores the reference. For service or startup changes the app retains bounded registration values, including the command if present, in memory until monitoring stops or the incident expires. Process details can include a PID, time and image path. Some changes expose comparison digests only. No command from an alert runs. Never paste raw details into an untrusted destination because they can include secrets.

## Connect an OpenWrt test gateway

This requires the [perimeter-review package](../README.md) running on OpenWrt. The stock NETGEAR firmware does not provide this interface. Keep management restricted to a trusted LAN. Do not expose ubus or the dashboard to the internet.

1. Verify the monitor is enabled and the router produces `/var/run/perimeter-review/public/status.json`. Confirm that the router and PC clocks are correct. Use HTTPS on port 443 with `uhttpd-mod-ubus`, `rpcd`, and `rpcd-mod-file`. Keep ubus authentication enabled. The package's ACL grants read access to this report and its resolved path only.
2. Create a dedicated, random reporting password. Generate its password hash on a trusted system using an interactive prompt such as `openssl passwd -6` with a compatible OpenWrt crypt implementation. Keep the password in a password manager. Never use the administrator or Wi-Fi password.
3. Use separate reporter accounts for independent revocation. Add the following login sections to `/etc/config/rpcd`, preserving all existing sections. Replace the placeholders with three independent password hashes. Keep only the named read group. Apply the change by restarting rpcd from a trusted local management session. This may sign out existing LuCI sessions. Existing `perimeter-report` accounts remain compatible.

```text
config login
        option username 'perimeter-report-pc1'
        option password 'REPLACE_WITH_PC1_HASH'
        list read 'perimeter-review'

config login
        option username 'perimeter-report-pc2'
        option password 'REPLACE_WITH_PC2_HASH'
        list read 'perimeter-review'

config login
        option username 'perimeter-report-pc3'
        option password 'REPLACE_WITH_PC3_HASH'
        list read 'perimeter-review'
```

   Install the same build separately on each PC and enter its own reporter username and password in **Router → Connect router**. Additional accounts can use a suffix of 1–12 lowercase letters or digits. All clients read the same gateway report. Windows evidence, local decisions and review budgets stay separate. There is no central PC management server.

4. Verify the actual uHTTPd certificate over a trusted router console or previously verified SSH connection. For the default certificate path with OpenSSL available, run `openssl x509 -in /etc/uhttpd.crt -noout -fingerprint -sha256`. For a DER certificate add `-inform DER`. Use the configured certificate path if different. Keep its SHA-256 fingerprint independent of the connection being verified.
5. Click **Connect router**. Enter the private IPv4 address, fingerprint hex digits and reporting password. The app checks the certificate fingerprint and dates before sending credentials. It requires a successful read before saving settings. It will pause on a certificate or account rejection. Verify any certificate change independently. Re-pairing starts a new report history.

## Reading the dashboard

The app polls the pinned HTTPS endpoint every 20 seconds while the user is signed in and the app is running. The current firmware prototype publishes five-minute windows. The dashboard shows estimated denied WAN packets, outbound new-state packets, upload MiB, a 24-hour chart and recent alerts. New-state packets include retransmissions. Offloading and gaps can reduce coverage. Each bar is an observed window. Missing windows are never counted as zero.

Schema 2 adds a heartbeat every 20 seconds. A heartbeat older than 40 seconds, a backwards sequence or reuse of a recently retired stream triggers a reporting warning. The dashboard distinguishes DNS policy changes, upstream changes, missing approval and sensor failure. Check unexpected changes at the gateway before approving anything. The app remembers recent event IDs across polls and restarts, records router restarts and reports missed events when the gateway journal overflows.

Fresh DNS warnings take priority over simultaneous traffic warnings. A fresh traffic warning gets a toast on the next successful poll. Same-kind traffic warnings are grouped for 15 minutes. An escalation can alert immediately. Two consecutive polling failures, a traffic reading older than seven minutes, explicit telemetry failure or loss of account access produce a reporting warning. Recovery and review failures also appear in the event list. The app presents router-generated reviews as plain text. No model response can run a command.

History is limited to 2,016 windows and 100 service events within seven days, pruned on successful updates. The list displays the newest 100 combined alerts and events. The router supplies only its latest window and bounded alert history, so the PC cannot reconstruct all missed traffic after sleep. Recovered traffic alerts older than seven minutes stay silent. Earlier DNS events can produce a single summary. Time labels use local time.

The app stores settings and history in `%LOCALAPPDATA%\PerimeterReports` using Windows DPAPI for the current user. Processes running as that user can access the data. **Router → Router settings → Forget router** deletes the saved files. Remove the login from rpcd and reload it to revoke access at the gateway. Disable auto-start separately if enabled.

## Develop and verify

From this folder on Windows with the .NET 10 SDK, run the following commands. No third-party packages are required. For a separate one-time read-only diagnostic, run the executable with `--check-health` in a writable working directory. It writes source status, counts and health categories to `.artifacts/health-check.txt` in plain text. It skips process monitoring, Security, Sysmon, router access and saved preferences.

```powershell
dotnet publish -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -p:EnableSingleFileAnalyzer=false -o .artifacts/release
Start-Process -FilePath .\.artifacts\release\Perimeter.exe -ArgumentList '--self-test' -WindowStyle Hidden -Wait
Get-Content .artifacts\checks.txt
```

The self-test uses a fake RPC handler, temporary test data, a short-lived test certificate and offscreen WPF rendering. It leaves preview images in `.artifacts`. The [headless reporter test](../lab/README.md#windows-reporter-test-over-private-pipes) exercises pinned TLS, session handling and notification decisions for three simulated PCs without contacting a router or displaying toasts.

On an isolated lab gateway, verify the reporting account has no write groups, compare readings with the router UI, test certificate replacement, stop and resume telemetry, and check toast delivery while minimized.

The Windows interface was reviewed with [Unslop](https://github.com/heydamir/unslop/blob/main/skills/unslop/SKILL.md) by Damir Sokolovsky ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)).
