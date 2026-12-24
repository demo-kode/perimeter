# Run unelevated from the enrolled user's session.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Bundle,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$Sha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$InstallerSha256
)
$ErrorActionPreference='Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this launcher as the enrolled user.'
}
if (Get-Service PerimeterProcessStarts -ErrorAction SilentlyContinue) { throw 'Service already registered.' }
$manager = Join-Path $PSScriptRoot 'Manage-Service.ps1'
$binary = (Resolve-Path -LiteralPath "$Bundle/service/PerimeterProcessStarts.exe").Path
if ($binary -notmatch '^[a-zA-Z]:\\' -or (Get-FileHash -LiteralPath $binary).Hash -ne $Sha256) {
    throw 'Unexpected service binary.'
}
# Prevent a change to the checked installer during the UAC prompt.
$lock = [IO.File]::Open($manager, 'Open', 'Read', 'Read')
try {
    if ((Get-FileHash -InputStream $lock -Algorithm SHA256).Hash -ne $InstallerSha256) {
        throw 'Installer integrity check failed.'
    }
    $ps = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    $arguments = @('-NoProfile','-NonInteractive','-File',('"{0}"' -f $manager),
        '-Action','Install','-Sha256',$Sha256,'-Binary',('"{0}"' -f $binary),'-UserSid',$identity.User.Value)
    Write-Output 'REQUESTING_WINDOWS_APPROVAL'
    $installer = Start-Process -FilePath $ps -ArgumentList $arguments -WorkingDirectory ([Environment]::SystemDirectory) -Verb RunAs -WindowStyle Hidden -PassThru -Wait
    if ($installer.ExitCode -ne 0) { throw "Installer exited with code $($installer.ExitCode)." }
} finally { $lock.Dispose() }
$service = Get-Service PerimeterProcessStarts
if ($service.Status -ne 'Running' -or $service.StartType -ne 'Automatic') {
    throw 'Service did not reach automatic and running state.'
}
Write-Output 'PERIMETER_SERVICE_RUNNING'
