# Run from a dedicated PowerShell 7 process. Fresh per-user installation only.
[CmdletBinding()]
param([switch]$EnableMonitoring, [switch]$EnableCodexReview, [switch]$Sdk8, [switch]$BuildOnly,
    [string]$SysmonDirectory)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell 7 on Windows.' }
if ($EnableCodexReview -and !$EnableMonitoring) { throw 'Codex review requires local monitoring.' }
if ($BuildOnly -and ($EnableMonitoring -or $EnableCodexReview)) { throw 'BuildOnly does not change settings.' }
if ($SysmonDirectory) {
    if (!$BuildOnly) { throw 'Use -BuildOnly to stage a private Sysmon bundle.' }
    $SysmonDirectory=(Resolve-Path -LiteralPath $SysmonDirectory).Path
}
if (!$BuildOnly -and (Get-Process -Name Perimeter -ErrorAction SilentlyContinue)) { throw 'Perimeter is already running.' }
Set-Location -LiteralPath $PSScriptRoot
(Get-Process -Id $PID).PriorityClass = 'BelowNormal'
$install = Join-Path $PSScriptRoot '.artifacts/HomePC'
if (!$BuildOnly -and (Test-Path -LiteralPath $install)) { throw 'Existing portable installation left unchanged.' }
if ($EnableCodexReview) {
    $cli = "$env:LOCALAPPDATA\Programs\OpenAI\Codex\bin\codex.exe"
    if ((Get-AuthenticodeSignature -FilePath $cli).Status -ne 'Valid') { throw 'Check the local Codex installation.' }
    $env:CODEX_HOME = $env:OPENAI_API_KEY = $env:CODEX_API_KEY = $env:CODEX_ACCESS_TOKEN = $null
    $login = & $cli login status 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $login -notmatch 'Logged in using ChatGPT') { throw 'Sign into Codex using ChatGPT first.' }
    Write-Output 'Verified Codex ChatGPT sign-in.'
}
$stage = Join-Path $PSScriptRoot ('.artifacts/stage-' + [Guid]::NewGuid().ToString('N'))
$src = (New-Item -ItemType Directory -Path "$stage/windows").FullName
$cache = (New-Item -ItemType Directory -Path "$stage/cache").FullName
$fixtures = (New-Item -ItemType Directory -Path "$stage/testdata").FullName
Copy-Item -LiteralPath ../testdata/reports.json -Destination $fixtures
Get-ChildItem -Path *.cs,*.ico,*.xaml -File | Copy-Item -Destination $src
$project = Get-Content -LiteralPath Perimeter.csproj -Raw
if ($Sdk8) {
    # Use installed reference packs offline. Run on the installed .NET 10 Desktop runtime.
    $project = $project.Replace('net10.0-windows','net8.0-windows')
    if (!(& dotnet --list-runtimes | Select-String '^Microsoft.WindowsDesktop.App 10\.')) { throw 'Missing .NET 10 Desktop runtime.' }
}
Set-Content "$src/Perimeter.csproj" $project -Encoding utf8NoBOM
$env:DOTNET_CLI_HOME = $env:TEMP = $env:TMP = $cache
$env:DOTNET_CLI_TELEMETRY_OPTOUT = $env:DOTNET_NOLOGO = '1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = 'true'
$env:DOTNET_PROCESSOR_COUNT = '1'
$env:NUGET_PACKAGES = "$cache/packages"
$env:NUGET_HTTP_CACHE_PATH = "$cache/http"
$env:MSBUILDDISABLENODEREUSE = '1'
$build = "$stage/ready"
& dotnet build "$src/Perimeter.csproj" -c Release -o $build --source $fixtures --disable-build-servers -m:1 -p:NuGetAudit=false -p:UseSharedCompilation=false
if ($LASTEXITCODE) { throw 'Offline build failed.' }
if ($Sdk8) {
    $runtime = "$build/Perimeter.runtimeconfig.json"
    $settings = Get-Content $runtime -Raw | ConvertFrom-Json
    foreach ($framework in $settings.runtimeOptions.frameworks) { $framework.version = '10.0.0' }
    $settings | ConvertTo-Json -Depth 10 | Set-Content $runtime -Encoding utf8NoBOM
}
$test = Start-Process -FilePath "$build/Perimeter.exe" -WorkingDirectory $stage -ArgumentList '--self-test' -WindowStyle Hidden -PassThru -Wait
if ($test.ExitCode -ne 0) { throw "Self-test failed. See $stage/.artifacts/checks.txt" }
Get-Content "$stage/.artifacts/checks.txt"
if ($BuildOnly) {
    $service = (New-Item -ItemType Directory -Path "$stage/service").FullName
    $compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    $code = "$PSScriptRoot\..\windows-service"
    $binary = "$service\PerimeterProcessStarts.exe"
    $flags = @('/nologo','/noconfig','/platform:x64','/optimize+','/warnaserror+',
        '/reference:System.dll,System.Core.dll,System.ServiceProcess.dll,Microsoft.CSharp.dll')
    & $compiler @flags "/out:$binary" "$code\ProcessStarts.cs"
    if ($LASTEXITCODE) { throw 'Service build failed.' }
    & $compiler @flags "/out:$stage\ServiceChecks.exe" /main:PerimeterService.ServiceChecks "$code\ProcessStarts.cs" "$code\ServiceChecks.cs"
    if ($LASTEXITCODE) { throw 'Service test build failed.' }
    & "$stage\ServiceChecks.exe"
    if ($LASTEXITCODE) { throw 'Service test failed.' }
    Write-Output "SERVICE_SHA256 $((Get-FileHash -LiteralPath $binary).Hash)"
    if ($SysmonDirectory) {
        & "$code/Install-Sysmon.ps1" -Bundle $stage -SourceDirectory $SysmonDirectory
    }
    Write-Output "PERIMETER_BUNDLE $stage"
    return
}
New-Item -ItemType File -Path "$build/Perimeter.portable" | Out-Null
if ($EnableMonitoring) {
    $data = (New-Item -ItemType Directory -Path "$build/Data").FullName
    $options = @{ Enabled=$true; Extended=$false; Agent=[bool]$EnableCodexReview; SearchReviews=[bool]$EnableCodexReview; RouterPaused=$true; Patches=$false }
    $json = [Text.Encoding]::UTF8.GetBytes(($options | ConvertTo-Json -Compress))
    $encrypted = [Security.Cryptography.ProtectedData]::Protect($json,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    [IO.File]::WriteAllBytes("$data/monitoring",$encrypted)
}
if (Test-Path -LiteralPath $install) { throw 'Destination already in use.' }
[IO.Directory]::Move($build,$install)
$env:TEMP = $env:TMP = (New-Item -ItemType Directory -Path "$install/Temp").FullName
$live = Start-Process -FilePath "$install/Perimeter.exe" -WorkingDirectory $install -ArgumentList '--quiet','--verify-start' -WindowStyle Hidden -PassThru
Write-Output "PERIMETER_STARTED $($live.Id)"
