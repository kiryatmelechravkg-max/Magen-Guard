<#
.SYNOPSIS
  Builds the POC tools and optionally runs the tests or publishes self-contained executables.

.EXAMPLE
  .\build.ps1 -Test
  .\build.ps1 -Test -Filter 'FullyQualifiedName~Diagnostics'   # only matching tests
  .\build.ps1 -Publish      # self-contained single-file ProbeApp/NetServer in .\artifacts
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')] [string] $Configuration = 'Debug',
    [switch] $Test,
    [string] $Filter = '',   # passed to dotnet test --filter, for example 'FullyQualifiedName~Diagnostics'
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
    # Every project runs even if an earlier one fails, so one run reports everything.
    $failed = @()
    foreach ($p in @('Baseline.Tests', 'AppContainer.Tests')) {
        $extra = @()
        if ($Filter -ne '') { $extra = @('--filter', $Filter) }
        & dotnet test "tests/$p/$p.csproj" -c $Configuration @extra `
            --logger "trx;LogFileName=$p.trx" --results-directory artifacts/test-results
        if ($LASTEXITCODE -ne 0) { $failed += $p }
    }
    if ($failed.Count -gt 0) { throw "Test projects failed: $($failed -join ', ')" }
}
