# Run under the same Windows account as the tray. Check never requests UAC.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Security','Sysmon')][string]$Feed,
    [ValidateSet('Check','Grant','Revoke')][string]$Action='Check',
    [string]$ElevatedFor
)
$ErrorActionPreference='Stop'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$admin=[Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$sid=$identity.User
$channel=if ($Feed -eq 'Security') {'Security'} else {'Microsoft-Windows-Sysmon/Operational'}

function Get-FeedAccess {
    $query=[Diagnostics.Eventing.Reader.EventLogQuery]::new($channel,'LogName','*[System[EventRecordID=0]]')
    $reader=$null
    try {
        $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        $record=$reader.ReadEvent()
        if ($record) { $record.Dispose() }
        return 'Readable'
    } catch {
        $reason=$_.Exception.GetBaseException()
        if ($reason -is [UnauthorizedAccessException]) { return 'AccessDenied' }
        if ($reason -is [Diagnostics.Eventing.Reader.EventLogNotFoundException]) { return 'Missing' }
        # HRESULT_FROM_WIN32(ERROR_WMI_INSTANCE_NOT_FOUND). A registered
        # channel can still lack its private trace session on the current boot.
        if ($reason -is [Diagnostics.Eventing.Reader.EventLogException] -and
            $reason.HResult -eq -2147020695) { return 'SessionUnavailable4201' }
        throw
    } finally { if ($reader) { $reader.Dispose() } }
}

function Get-UpdatedDescriptor([string]$Sddl,[string]$Operation,[Security.Principal.SecurityIdentifier]$Account) {
    $sd=[Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
    $acl=$sd.DiscretionaryAcl
    if (!$acl -or !$acl.Count) { throw 'Unexpected channel permissions.' }
    $indices=@(for ($i=0; $i -lt $acl.Count; $i++) {
        if ($acl[$i].IsInherited) { throw 'Review inherited permissions manually.' }
        if ($acl[$i].SecurityIdentifier -eq $Account) { $i }
    })
    if ($Operation -eq 'Grant') {
        if ($indices.Count) { throw 'Existing account rule left unchanged.' }
        $entry=[Security.AccessControl.CommonAce]::new('None','AccessAllowed',1,$Account,$false,$null)
        $acl.InsertAce($acl.Count,$entry)
    } elseif ($Operation -eq 'Revoke') {
        if ($indices.Count -ne 1) { throw 'Expected exactly one direct account rule.' }
        $entry=$acl[$indices[0]]
        if ($entry.AceType -ne 'AccessAllowed' -or $entry.AceFlags -ne 'None' -or $entry.AccessMask -ne 1) {
            throw 'Refusing to change a different permission.'
        }
        $acl.RemoveAce($indices[0])
    } else { throw 'Unknown operation.' }
    return $sd.GetSddlForm('All')
}

if ($admin) {
    if ($ElevatedFor -cne $sid.Value -or $Action -eq 'Check') { throw 'Start as the normal tray user.' }
    $log=[Diagnostics.Eventing.Reader.EventLogConfiguration]::new($channel)
    try {
        $before=$log.SecurityDescriptor
        $after=Get-UpdatedDescriptor $before $Action $sid
        $log.SecurityDescriptor=$after
        $log.SaveChanges()
    } finally { $log.Dispose() }
    return
}
if ($ElevatedFor) { throw 'Elevation failed.' }
$access=Get-FeedAccess
Write-Output "$Feed $access"
if ($Action -eq 'Check' -or ($Action -eq 'Grant' -and $access -eq 'Readable')) { return }
if ($access -eq 'Missing') { throw 'Install the provider before changing log access.' }
if ($access -eq 'SessionUnavailable4201') { throw 'Event session unavailable (4201). Verify the channel after restarting Windows.' }
if ($Action -eq 'Grant' -and $access -ne 'AccessDenied') { throw 'Unexpected access check.' }
if (!$sid.IsAccountSid()) { throw 'Expected a user account.' }
$lock=[IO.File]::Open($PSCommandPath,'Open','Read','Read')
try {
    $arguments=@('-NoProfile','-NonInteractive','-File',('"{0}"' -f $PSCommandPath),
        '-Feed',$Feed,'-Action',$Action,'-ElevatedFor',$sid.Value)
    $child=Start-Process -FilePath (Get-Process -Id $PID).Path -Verb RunAs -WorkingDirectory ([Environment]::SystemDirectory) -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
    if ($child.ExitCode -ne 0) { throw "Windows could not apply the $Feed read rule." }
} finally { $lock.Dispose() }
$access=Get-FeedAccess
Write-Output "$Feed $access"
if ($Action -eq 'Grant' -and $access -ne 'Readable') { throw 'Log still unavailable. Check Windows policy.' }
