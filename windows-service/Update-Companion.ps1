# Run from a normal (unelevated) PowerShell 7 window.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Bundle,[switch]$CheckOnly,[switch]$ReviewSettings)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this check as the enrolled Windows user without elevation.'
}
$artifacts = (Resolve-Path -LiteralPath "$PSScriptRoot/../windows/.artifacts").Path
$stage = Get-Item -LiteralPath $Bundle
if ($stage.Parent.FullName -ne $artifacts -or $stage.Name -notmatch '^stage-[a-f0-9]{32}$' -or $stage.LinkType) {
    throw 'Expected a local build from Install-Local -BuildOnly.'
}
$ready = Join-Path $stage.FullName 'ready'
$install = Join-Path $artifacts 'HomePC'
if (!(Test-Path -LiteralPath "$install/Perimeter.portable")) { throw 'Portable companion installation missing.' }
if (!$CheckOnly -and (Get-Process Perimeter -ErrorAction SilentlyContinue)) {
    throw 'Choose Exit in the Perimeter tray menu before updating.'
}
# Keep the live diagnostic separate. Its connection would occupy the only
# service pipe until the next heartbeat and create another WMI subscription.
$probe = Start-Process -FilePath "$ready/Perimeter.exe" -WorkingDirectory $stage.FullName -ArgumentList '--self-test' -WindowStyle Hidden -Wait -PassThru
if ($probe.ExitCode -ne 0) { throw 'Offline test failed. Existing companion left unchanged.' }
Write-Output 'Offline checks passed. No live service probe requested.'
if ($CheckOnly) { return }
if (Get-Process Perimeter -ErrorAction SilentlyContinue) { throw 'Choose Exit in the Perimeter tray menu before updating.' }
$backup = (New-Item -ItemType Directory -Path "$($stage.FullName)/previous").FullName
$changed = @()
$oldTemp = $env:TEMP
$oldTmp = $env:TMP
try {
    foreach ($file in 'Perimeter.exe','Perimeter.dll','Perimeter.deps.json','Perimeter.runtimeconfig.json','Perimeter.pdb') {
        [IO.File]::Replace("$ready/$file","$install/$file","$backup/$file")
        $changed += $file
    }
    $env:TEMP=$env:TMP="$install/Temp"
    $launch = @('--tray','--verify-start')
    if ($ReviewSettings) { $launch += '--review-settings' }
    Start-Process -FilePath "$install/Perimeter.exe" -WorkingDirectory $install -ArgumentList $launch -WindowStyle Hidden
} catch {
    foreach ($file in $changed) { [IO.File]::Replace("$backup/$file","$install/$file","$ready/$file") }
    throw
} finally {
    $env:TEMP = $oldTemp
    $env:TMP = $oldTmp
}
