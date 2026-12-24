# Run as the companion user. Only the signed Sysmon installer gets UAC.
[CmdletBinding(DefaultParameterSetName='Check')]
param(
    [Parameter(Mandatory)][string]$Bundle,
    [Parameter(Mandatory,ParameterSetName='Prepare')][string]$SourceDirectory,
    [Parameter(Mandatory,ParameterSetName='Install')][switch]$Install
)
$ErrorActionPreference='Stop'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64' -or
    ![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell 7 on x64 Windows.' }
$user=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Start as the normal Perimeter user.'
}
$root=(Resolve-Path -LiteralPath "$PSScriptRoot/../windows/.artifacts").Path
$stage=Get-Item -LiteralPath $Bundle
if ($stage.Parent.FullName -ne $root -or $stage.Name -notmatch '^stage-[a-f0-9]{32}$' -or $stage.LinkType) {
    throw 'Expected a local Perimeter build bundle.'
}
$directory=Join-Path $stage.FullName 'sysmon'
$exe=Join-Path $directory 'Sysmon64.exe'
$config=Join-Path $directory 'Perimeter.xml'
$license=Join-Path $directory 'Eula.txt'
# Sysinternals standalone 15.31. Recheck the release and license before changing pins.
$imageHash='B77C0B98FC1BADCC362D2A11DF45F55361D54DC1B73B38E77D29A9BF1DEA9B5A'
$licenseHash='8329BCBADC7F81539A4969CA13F0BE5B8EB7652B912324A1926FC9BFB6EC005A'
function Assert-SysmonFile([string]$Path,[string]$Hash) {
    $file=Get-Item -LiteralPath $Path
    if ($file.LinkType -or $file.PSIsContainer -or (Get-FileHash -LiteralPath $Path).Hash -ne $Hash) {
        throw "Unexpected file $($file.Name). No installation attempted."
    }
}
# Only the remote support families used by AppIdentity. No DNS lookups.
$images='screenconnect;connectwisecontrol;anydesk;teamviewer;quickassist;quick assist;rustdesk;splashtop;srserver;srsos;ultraviewer;remoting_host;chromeremotedesktop;remotepc;logmein;gotoassist;g2ax_comm_expert;g2ax_user_high'
$xml=@"
<Sysmon schemaversion="4.82">
  <DnsLookup>false</DnsLookup>
  <EventFiltering>
    <RuleGroup groupRelation="or">
      <ProcessCreate onmatch="include">
        <Image condition="contains any">$images</Image>
        <OriginalFileName condition="contains any">$images</OriginalFileName>
      </ProcessCreate>
    </RuleGroup>
    <NetworkConnect onmatch="include">
      <Image condition="contains any">$images</Image>
    </NetworkConnect>
  </EventFiltering>
</Sysmon>
"@
$xml=$xml.Replace("`r","")
if ($PSCmdlet.ParameterSetName -eq 'Prepare') {
    $source=Join-Path $SourceDirectory 'Sysmon64.exe'
    $terms=Join-Path $SourceDirectory 'Eula.txt'
    Assert-SysmonFile $source $imageHash
    Assert-SysmonFile $terms $licenseHash
    New-Item -ItemType Directory -Path $directory | Out-Null
    [IO.File]::Copy($source,$exe)
    [IO.File]::Copy($terms,$license)
    [IO.File]::WriteAllText($config,$xml)
}
if ((Get-Item -LiteralPath $directory).LinkType -or @(Get-ChildItem -LiteralPath $directory -Force).Count -ne 3) {
    throw 'Unexpected bundle contents.'
}
$locks=@()
try {
    foreach ($file in $exe,$config,$license) { $locks+=[IO.File]::Open($file,'Open','Read','Read') }
    Assert-SysmonFile $exe $imageHash
    Assert-SysmonFile $license $licenseHash
    Assert-SysmonFile $config ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($xml))))
    $sig=Get-AuthenticodeSignature -LiteralPath $exe
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '^CN=Microsoft Windows Publisher, O=Microsoft Corporation,') {
        throw 'Sysmon signature check failed.'
    }
    Write-Output 'SYSMON_BUNDLE_VERIFIED'
    if (!$Install) { return }
    # Do not replace another installation, change existing rules or mix with inbox Sysmon.
    if ((Get-Service -Name 'Sysmon*') -or (Test-Path -LiteralPath "$env:windir/System32/Sysmon.exe") -or
        (Get-ChildItem -Path "$env:windir/Sysmon*.exe","$env:windir/System32/drivers/Sysmon*.sys") -or
        [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames() -contains 'Microsoft-Windows-Sysmon/Operational') {
        throw 'Existing Sysmon components found. Review them before installing.'
    }
    Write-Output 'SYSMON_REQUESTING_UAC'
    # Sysmon can prompt for the license in its console. Keep it visible for the user.
    $installer=Start-Process -FilePath $exe -WorkingDirectory ([Environment]::SystemDirectory) -Verb RunAs -WindowStyle Normal -ArgumentList @('-i',('"{0}"' -f $config)) -PassThru -Wait
    if ($installer.ExitCode -ne 0) { throw "Sysmon setup exited with code $($installer.ExitCode)." }
    $svc=Get-Service -Name Sysmon64
    if ($svc.Status -ne 'Running' -or $svc.StartType -ne 'Automatic') { throw 'Check Sysmon service status.' }
    Write-Output 'SYSMON_RUNNING'
} finally {
    foreach ($stream in $locks) { $stream.Dispose() }
}
