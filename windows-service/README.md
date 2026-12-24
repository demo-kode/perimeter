# Perimeter process-start service

This optional component gives one Windows account live process-start coverage. Normal tray launches use two-second process snapshots, even when the service is installed. Keep that default on systems affected by WMI memory growth. The tray app, Codex CLI, account settings and event history stay in the normal user session. The service has no Codex or router integration.

## Optional Sysmon and Security feeds

The companion reads both channels in the signed-in user's session when additional checks are enabled. The process-start service does not read them. Keep snapshot mode on machines affected by WMI memory growth.

For a private local bundle on x64 Windows, extract Microsoft's [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) download and run the following from `windows` in a fresh 64-bit PowerShell 7 process. Include `-Sdk8` only when using the offline SDK fallback. The build checks the pinned Sysmon 15.31 x64 executable, Microsoft signature and license file. Keep the resulting bundle on your own device under the [Sysinternals license](https://learn.microsoft.com/en-us/sysinternals/license-terms). Never publish or commit the executable.

```powershell
./Install-Local.ps1 -BuildOnly -SysmonDirectory "$HOME/Downloads/Sysmon"
```

Set `$bundle` to the printed `PERIMETER_BUNDLE` path. From the same folder, check the files, then install interactively. To add Sysmon to an existing local build first run `../windows-service/Install-Sysmon.ps1 -Bundle $bundle -SourceDirectory "$HOME/Downloads/Sysmon"` once. Preparing or checking the bundle does not install anything.

```powershell
../windows-service/Install-Sysmon.ps1 -Bundle $bundle
../windows-service/Install-Sysmon.ps1 -Bundle $bundle -Install
```

Only Microsoft's installer requests elevation for setup. Review any license prompt in its console. The installer leaves existing Sysmon installations alone. The included XML targets process creation and network events for remote support tools using name filters. Renamed tools can be missed. Windows can store command lines and network addresses in the original logs. Perimeter uses selected fields to match an outbound connection to a running app in the current session. Installation does not enable the WMI subscription or change audit policy.

On supported Windows releases, [built-in Sysmon](https://learn.microsoft.com/windows/security/operating-system-security/sysmon/how-to-enable-sysmon) can use the same `sysmon/Perimeter.xml` from the prepared bundle. Choose one installation method per machine. If the standalone setup rolls back, verify that the service and driver are absent before enabling the Windows feature. Skip standalone setup on PCs that already have the built-in version.

Check the two channels as the tray user. The default action requests no elevation and prints no event contents.

```powershell
../windows-service/Set-EventReadAccess.ps1 -Feed Sysmon
../windows-service/Set-EventReadAccess.ps1 -Feed Security
```

For `Missing`, check the provider installation. For `SessionUnavailable4201`, Windows could not open the event tracing session. A running service alone cannot confirm log coverage. If the Sysmon channel was just installed and its [AutoLogger](https://learn.microsoft.com/windows/win32/etw/configuring-and-starting-an-autologger-session) is set to start on boot, restart Windows and run the check again. The permission helper leaves the rules alone while this error persists.

For `AccessDenied`, decide whether the whole Windows account may read that channel. **All programs under that user would gain read access to the entire channel**, including events the tray does not use. To opt in for one feed only, add `-Action Grant` to that feed's command and approve the Windows prompt as the same user. The script adds only read access and refuses an existing direct account rule. Use `-Action Revoke` only for a rule you added this way. This removes a matching direct read-only rule and leaves other permissions alone. The tray retries unavailable feeds after one minute. Check **Daily report → Source details**.

## Boundaries

- Windows starts `PerimeterProcessStarts` automatically as LocalSystem with the service privilege list limited to `SeChangeNotifyPrivilege`. LocalSystem still has extensive access. Only install a reviewed build. The unsigned executable belongs in the protected Program Files folder created by the installer. Never register an executable in the checkout.
- The service accepts one local reader. The access list denies network clients and grants the enrolled SID read and synchronize access. Other processes running under that account can also connect. The service gets the client session ID from Windows and filters WMI events to that session. It subscribes only while connected and releases the subscription on disconnect, logoff, service stop or a failed write.
- The one-way byte stream carries an eight-byte little-endian header (process ID, UTF-8 byte length) and the executable basename. Two zeros indicate readiness or a heartbeat. No command lines, file paths or instructions pass through the pipe. The service does not retain an event history.
- The companion checks the pipe server PID against the running service in the Service Control Manager. It rejects invalid names, oversized frames and stalled reads. An explicit `--live-process-starts` launch allows one connection attempt. Live coverage includes a ten-second reconciliation scan. After a disconnect or sensor restart the tray uses two-second snapshots for the rest of that run. Brief processes may be missed. The tray never subscribes to WMI directly.

## Build and test without administration

From the sibling `windows` directory in PowerShell 7, run the following command. Omit `-Sdk8` when building with the .NET 10 SDK. The offline fallback uses the installed .NET 8 SDK and runs the companion on .NET 10 Desktop. The service uses the .NET Framework compiler included with Windows.

```powershell
pwsh -NoProfile -NonInteractive -File .\Install-Local.ps1 -BuildOnly -Sdk8
```

The command leaves the active companion alone. Keep the `PERIMETER_BUNDLE` path and `SERVICE_SHA256` value from the trusted build output. The non-admin tests exercise the companion, malformed input, a false pipe server, cancellation, a real local test pipe, the access list and stalled reads. The live WMI check requires an installed service.

## Install on one PC

Obtain approval for the machine-wide installation and the Windows elevation prompt. Start in the same normal PowerShell 7 window under the user who will run Perimeter. Supply this build's printed path and digest. Verify the installer script separately before elevation. Do not take a digest from an untrusted download.

```powershell
$bundle = 'REPLACE_WITH_PERIMETER_BUNDLE'
$hash = 'REPLACE_WITH_SERVICE_SHA256'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$manager = (Resolve-Path ..\windows-service\Manage-Service.ps1).Path
$binary = (Resolve-Path "$bundle\service\PerimeterProcessStarts.exe").Path
if ((Get-FileHash -LiteralPath $binary).Hash -ne $hash) { throw 'Unexpected image' }
$windowsPS = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
$arguments = @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $manager),
    '-Action','Install','-Sha256',$hash,'-Binary',('"{0}"' -f $binary),'-UserSid',$sid)
$install = Start-Process -FilePath $windowsPS -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -Wait -PassThru
if ($install.ExitCode) { throw 'Service installation failed' }
```

The installer validates the image before and after writing, creates a directory controlled by Administrators and SYSTEM, and refuses to replace existing registrations. It leaves Windows auditing, WMI access policies, firewall settings and the companion's sign-in startup choice unchanged.

## Verify and update the existing portable companion

Run the following under the enrolled account without elevation using a fresh bundle built from this revision. Older builds may subscribe to WMI automatically. The tray can stay open for this offline check.

```powershell
& ..\windows-service\Update-Companion.ps1 -Bundle $bundle -CheckOnly
```

The check runs the staged app's offline self-tests. If they pass, select **Exit** from the old Perimeter tray icon to save the journal. Then run the update.

```powershell
& ..\windows-service\Update-Companion.ps1 -Bundle $bundle
```

The update repeats the offline check, keeps the previous executable files under the bundle's `previous` folder, preserves `HomePC\Data` and starts the tray app with your saved notification preference. With monitoring enabled, **Daily report → Source details → Process starts** should show **Snapshots only**. During the first four minutes, `./Get-StartupCheck.ps1` should show `LaunchSource` as `Snapshots` with advancing scan timestamps.

For a separate live diagnostic on a test PC, exit the tray and allow the service to release any existing connection. Run `Perimeter.exe --check-service` from the build. This opens the service pipe, creates a WMI subscription and checks the PID and name of a short-lived child. Exit code zero indicates success. Let the service return to listening before attempting a live launch. Avoid this diagnostic while investigating WMI memory growth.

## Remove

The service is independent of the checkout and survives deleting it. Keep the installation digest and installer for removal. With the same variables as above, use this separate elevation prompt to stop and remove only the matching service and protected image.

```powershell
$arguments = @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $manager),
    '-Action','Remove','-Sha256',$hash)
$remove = Start-Process -FilePath $windowsPS -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -Wait -PassThru
if ($remove.ExitCode) { throw 'Service removal failed' }
```

The companion continues with snapshots. Removing the service does not erase per-user data or uninstall the companion.
