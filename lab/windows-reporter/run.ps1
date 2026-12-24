# Run in a dedicated PowerShell process. Everything generated stays in the lab directory.
[CmdletBinding()]
param([switch]$LabNet8, [switch]$Runtime10)
$ErrorActionPreference = 'Stop'
$process = Get-Process -Id $PID
$process.PriorityClass = 'BelowNormal'
Set-Location -LiteralPath $PSScriptRoot
$cache = (New-Item -ItemType Directory -Path .cache -Force).FullName
$env:DOTNET_PROCESSOR_COUNT = '1'
$env:DOTNET_CLI_HOME = $cache
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = 'true'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_CLI_USE_MSBUILD_SERVER = '0'
$env:MSBUILDDISABLENODEREUSE = '1'
$env:TEMP = $env:TMP = $cache
$env:NUGET_PACKAGES = "$cache\packages"
$env:NUGET_HTTP_CACHE_PATH = "$cache\http"
$env:NUGET_PLUGINS_CACHE_PATH = "$cache\plugins"
$framework = if ($LabNet8) { 'net8.0-windows' } else { 'net10.0-windows' }
& dotnet build ReporterLab.csproj -c Release --disable-build-servers -m:1 -p:UseSharedCompilation=false "-p:LabNet8=$LabNet8" --source $PSScriptRoot
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$binary = "bin\Release\$framework\ReporterLab.dll"
if ($LabNet8 -and $Runtime10) {
    # .NET 10 includes System.IO.Pipelines in the base runtime.
    $config = "$cache\test10.runtimeconfig.json"
    '{"runtimeOptions":{"tfm":"net10.0","framework":{"name":"Microsoft.WindowsDesktop.App","version":"10.0.0"}}}' |
        Set-Content -LiteralPath $config -Encoding ascii
    & dotnet exec --runtimeconfig $config $binary
} else {
    & dotnet $binary
}
exit $LASTEXITCODE
