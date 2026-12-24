# One local reading. Use the service manager and Windows event logs so the
# diagnostic never issues WMI queries, connects to the pipe or starts services.
[CmdletBinding()]
param([datetime]$Since = (Get-Date).AddHours(-24))

$ErrorActionPreference = 'Stop'
if ($Since -gt (Get-Date)) { throw 'The sample start must be in the past.' }

function Get-WinmgmtPid {
    $service = & "$env:SystemRoot\System32\sc.exe" queryex Winmgmt
    if ($LASTEXITCODE -ne 0 -or ($service -join "`n") -notmatch '(?m)^\s*PID\s*:\s*(\d+)\s*$') {
        throw 'Cannot identify the Winmgmt host.'
    }
    return [int]$Matches[1]
}

function Read-RecentEvents([hashtable]$Filter, [int]$Limit) {
    try {
        Get-WinEvent -FilterHashtable $Filter -MaxEvents $Limit -ErrorAction Stop
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
    }
}

$hostId = Get-WinmgmtPid
if (!$hostId) { throw 'Winmgmt is stopped.' }
$process = Get-Process -Id $hostId
$sample = Get-Date
$events = @(Read-RecentEvents @{
    LogName='Microsoft-Windows-WMI-Activity/Operational'
    Id=5858,5860
    StartTime=$Since
    EndTime=$sample
} 2049)
$starts = $throttled = $throttledStarts = 0
foreach ($event in ($events | Select-Object -First 2048)) {
    $data = ([xml]$event.ToXml()).Event.UserData.FirstChild
    # Count the query class, never the text, user or command line.
    if ($event.Id -eq 5860) {
        if ($data.Query -match '\bWin32_ProcessStartTrace\b') { $starts++ }
    } elseif ($data.PossibleCause -match 'Max Memory quota') {
        $throttled++
        if ($data.Operation -match '\bWin32_ProcessStartTrace\b') { $throttledStarts++ }
    }
}
$exhaustion = @(Read-RecentEvents @{
    LogName='System'
    ProviderName='Microsoft-Windows-Resource-Exhaustion-Detector'
    Id=2004
    StartTime=$Since
    EndTime=$sample
} 1)
# A standard user may get HasExited=true on a running SYSTEM process.
# Use SCM for the identity check on both sides of the event read.
if ((Get-WinmgmtPid) -ne $hostId) {
    throw 'Winmgmt restarted during the sample. Take a fresh reading.'
}
[pscustomobject]@{
    SampleUtc = $sample.ToUniversalTime().ToString('o')
    SinceUtc = $Since.ToUniversalTime().ToString('o')
    WinmgmtHostPid = $hostId
    PrivateMiB = [math]::Round($process.PrivateMemorySize64 / 1MB, 2)
    WorkingSetMiB = [math]::Round($process.WorkingSet64 / 1MB, 2)
    PeakWorkingSetMiB = [math]::Round($process.PeakWorkingSet64 / 1MB, 2)
    ProcessService = if ($s = Get-Service PerimeterProcessStarts -ErrorAction SilentlyContinue) { $s.Status.ToString() } else { 'Unavailable' }
    WmiEventLimitReached = $events.Count -gt 2048
    ProcessStartRegistrations = $starts
    MemoryQuotaCancellations = $throttled
    ProcessStartQuotaCancellations = $throttledStarts
    LatestSystemExhaustionUtc = if ($exhaustion.Count) { $exhaustion[0].TimeCreated.ToUniversalTime().ToString('o') }
}
