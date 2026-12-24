# Load the helpers via the non-elevated, read-only check. Test only synthetic ACLs.
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Set-EventReadAccess.ps1" -Feed Sysmon -Action Check
$user=[Security.Principal.SecurityIdentifier]::new('S-1-5-21-11-22-33-1004')
$example='O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)'
$original=[Security.AccessControl.RawSecurityDescriptor]::new($example).GetSddlForm('All')
$added=Get-UpdatedDescriptor $original 'Grant' $user
$acl=[Security.AccessControl.RawSecurityDescriptor]::new($added).DiscretionaryAcl
if ($acl.Count -ne 4 -or $acl[3].AccessMask -ne 1 -or $acl[3].SecurityIdentifier -ne $user -or
    $acl[3].AceType -ne 'AccessAllowed') { throw 'Expected only a read grant.' }
if ((Get-UpdatedDescriptor $added 'Revoke' $user) -cne $original) { throw 'Permissions did not round trip.' }
foreach ($case in @(@($added,'Grant'),@($original,'Revoke'),
    @(($original+"(A;;0x5;;;$user)"),'Revoke'),@(($original+"(D;;0x1;;;$user)"),'Revoke'))) {
    $rejected=$false
    try { Get-UpdatedDescriptor $case[0] $case[1] $user } catch { $rejected=$true }
    if (!$rejected) { throw 'Unexpected ACL edit.' }
}
Write-Output 'PASS channel read grant, exact removal and conflicts'
