# Builds SecureErase on Windows: runs the tests, then publishes both executables (self-contained, single file,
# win-x64) into .\publish. Requires the .NET 8 SDK (dotnet) on PATH.
#   .\build.ps1                    # test + publish
#   .\build.ps1 -SkipTests         # publish only
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'

# Arguments are passed as an explicit string array: PowerShell splits a bare "-p:Name=value" token into
# "-p:" and "Name=value" when it is forwarded through a function's automatic $args.
function Invoke-DotNet {
    param([Parameter(Mandatory)][string[]]$Arguments)
    & dotnet $Arguments
    if ($LASTEXITCODE -ne 0) { throw "dotnet $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

if (-not $SkipTests) {
    Write-Host '== test =='
    Invoke-DotNet @('test', 'SecureErase.sln', '-c', $Configuration)
}

Write-Host '== publish =='
if (Test-Path -LiteralPath 'publish') { Remove-Item -LiteralPath 'publish' -Recurse -Force }
Invoke-DotNet @('publish', 'src/SecureErase.Cli', '-c', $Configuration, '-r', 'win-x64', '--self-contained', 'true',
    '-p:PublishSingleFile=true', '-o', 'publish/cli')
Invoke-DotNet @('publish', 'src/SecureErase.Gui', '-c', $Configuration, '-r', 'win-x64', '--self-contained', 'true',
    '-p:PublishSingleFile=true', '-p:IncludeNativeLibrariesForSelfExtract=true', '-o', 'publish/gui')

foreach ($exe in 'publish/cli/secure-erase.exe', 'publish/gui/SecureErase.exe') {
    if (-not (Test-Path -LiteralPath $exe)) { throw "missing: $exe" }
    $item = Get-Item -LiteralPath $exe
    Write-Host ('{0}  {1:N1} MB' -f $item.FullName, ($item.Length / 1MB))
}
