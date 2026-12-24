# Read just the bounded, encrypted verification snapshot written during the first four minutes.
$ErrorActionPreference = 'Stop'
$base = Join-Path $PSScriptRoot '.artifacts/HomePC'
$path = Join-Path $base 'Data/startup-check'
if (!(Test-Path -LiteralPath $path)) { throw 'No startup check saved yet.' }
$bytes = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
$status = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
$process = Get-Process -Id $status.Pid -ErrorAction SilentlyContinue
$active = $null -ne $process -and $process.Path -eq (Join-Path $base 'Perimeter.exe') -and $process.StartTime.ToUniversalTime() -le ([DateTimeOffset]$status.At).UtcDateTime
[pscustomobject]@{
    Running = $active
    SampleUTC = ([DateTimeOffset]$status.At).UtcDateTime.ToString('o')
    LastScanUTC = ([DateTimeOffset]$status.LastCheck).UtcDateTime.ToString('o')
    Monitoring = $status.Monitoring
    LaunchSource = $status.LaunchSource
    Muted = $status.Muted
    Paired = $status.Paired
    StorageOK = $status.StorageOK
    Feeds = $status.Feeds
    Gaps = $status.Gaps -join ', '
    Dropped = $status.Dropped
    Open = $status.Open
    Pending = $status.Pending
    High = $status.High
    ServiceRecordsWithDetails = $status.ServiceRecordsWithDetails
    Agent = $status.Agent
    Review = $status.Review
    Reviewed = $status.Reviewed
    CPUSeconds = if ($active) { [Math]::Round($process.CPU,2) }
    MemoryMiB = if ($active) { [Math]::Round($process.WorkingSet64/1MB,1) }
} | ConvertTo-Json -Compress
