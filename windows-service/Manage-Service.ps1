#Requires -RunAsAdministrator
# Use native 64-bit Windows PowerShell 5.1. Only the protected service is managed here.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Install','Remove')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Sha256,
    [string]$Binary,
    [string]$UserSid
)
$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Use 64-bit Windows PowerShell.'
}
$name = 'PerimeterProcessStarts'
$directory = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PerimeterProcessStarts'
$target = Join-Path $directory 'PerimeterProcessStarts.exe'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$existing = Get-Service -Name $name -ErrorAction SilentlyContinue
function Get-ImageDigest([byte[]]$Bytes) {
    $hash = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-','') }
    finally { $hash.Dispose() }
}
if ($Action -eq 'Remove') {
    if (!$existing -or ((Get-Item -LiteralPath $directory).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a protected service installation.'
    }
    $image = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name ImagePath).ImagePath
    if (!$image.StartsWith(('"' + $target + '" '),[StringComparison]::OrdinalIgnoreCase) -or
        (Get-ImageDigest ([IO.File]::ReadAllBytes($target))) -ne $Sha256) { throw 'Unexpected service image.' }
    Stop-Service -Name $name -ErrorAction Stop
    & $sc delete $name
    if ($LASTEXITCODE) { throw 'Windows could not unregister the service.' }
    [IO.File]::Delete($target)
    [IO.Directory]::Delete($directory,$false)
    return
}
if ($existing -or (Test-Path -LiteralPath $directory)) { throw 'Existing installation left untouched.' }
if (!$Binary -or $Binary -notmatch '^[a-zA-Z]:\\' -or $UserSid -notmatch '^S-1-(5-21|12-1)(-\d+){4}$') {
    throw 'Provide the local build path and the enrolled user SID from the unelevated session.'
}
$sid = [Security.Principal.SecurityIdentifier]::new($UserSid)
if (!$sid.IsAccountSid() -or $sid.Value -cne $UserSid) { throw 'Invalid user SID.' }
$bytes = [IO.File]::ReadAllBytes($Binary)
if ((Get-ImageDigest $bytes) -ne $Sha256) { throw 'Service digest mismatch.' }

# Do not move a user-owned executable or load a configuration from the checkout.
$admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$acl.SetOwner($admins)
foreach ($principal in $admins,$system) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $principal,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
$registered = $false
$created = $false
try {
    [void][IO.Directory]::CreateDirectory($directory,$acl)
    $stream = [IO.File]::Open($target,'CreateNew','Write','None')
    $created = $true
    try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
    $fileAcl = [IO.File]::GetAccessControl($target)
    $fileAcl.SetOwner($admins)
    [IO.File]::SetAccessControl($target,$fileAcl)
    if ((Get-ImageDigest ([IO.File]::ReadAllBytes($target))) -ne $Sha256) { throw 'Installed bytes differ.' }
    # Configure before allowing the service to run. No desktop interaction or account secrets.
    New-Service -Name $name -DisplayName 'Perimeter process starts' -DependsOn Winmgmt -StartupType Disabled `
        -BinaryPathName ('"' + $target + '" ' + $sid.Value) | Out-Null
    $registered = $true
    & $sc privs $name SeChangeNotifyPrivilege
    if ($LASTEXITCODE) { throw 'Could not limit service privileges.' }
    Set-Service -Name $name -StartupType Automatic
    Start-Service -Name $name
    Get-Service -Name $name | Select-Object Name,Status,StartType
} catch {
    if ($registered) {
        Stop-Service -Name $name -ErrorAction SilentlyContinue
        & $sc delete $name
        if ($LASTEXITCODE) { throw 'Service rollback failed. Inspect the registration before retrying.' }
    }
    if ($created) { [IO.File]::Delete($target) }
    if ([IO.Directory]::Exists($directory)) { [IO.Directory]::Delete($directory,$false) }
    throw
}
