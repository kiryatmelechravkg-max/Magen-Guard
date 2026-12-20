<#
.SYNOPSIS
  Builds the Phase 0 tools and optionally runs the baseline tests or publishes self-contained executables.

.EXAMPLE
  .\build.ps1 -Test
  .\build.ps1 -Publish      # self-contained single-file ProbeApp/NetServer in .\artifacts (needed from Phase 1 on)
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')] [string] $Configuration = 'Debug',
    [switch] $Test,
    [switch] $Publish
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Invoke-Dotnet {
    & dotnet @args
    if ($LASTEXITCODE -ne 0) { throw "dotnet $($args -join ' ') failed with exit code $LASTEXITCODE" }
}

$tools = @('ProbeApp', 'NetServer')
foreach ($t in $tools) {
    Invoke-Dotnet build "tests/$t/$t.csproj" -c $Configuration
}

if ($Publish) {
    foreach ($t in $tools) {
        Invoke-Dotnet publish "tests/$t/$t.csproj" -c Release -r win-x64 --self-contained true `
            -p:PublishSingleFile=true -o "artifacts/$t"
    }
}

if ($Test) {
    Invoke-Dotnet test tests/Baseline.Tests/Baseline.Tests.csproj -c $Configuration `
        --logger "trx;LogFileName=baseline.trx" --results-directory artifacts/test-results
}
