<#
 Phase 3.2.0 - preparation. NO WFP FILTER of any kind (no Block, no Permit) is created.
 Runs the loopback control matrix (IPv4 + IPv6, TCP), a read-only scan of existing ALE filters, and a temporary
 `netsh wfp capture` mechanics test. Needs an elevated PowerShell. Report: artifacts\findings\w320-prep.md
 EMERGENCY (separate window):  powershell -File .\tools\wfp-rollback.ps1 -Execute -StopCapture
                               powershell -File .\tools\cleanup-poc.ps1
#>
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'Run from an elevated PowerShell.'; exit 2 }
Write-Host 'EMERGENCY COMMAND: powershell -File .\tools\wfp-rollback.ps1 -Execute -StopCapture'
$root = Split-Path $PSScriptRoot -Parent
foreach ($proj in @('tests\ProbeApp\ProbeApp.csproj', 'tests\NetServer\NetServer.csproj', 'tools\MgWfp')) {
    & dotnet.exe build (Join-Path $root $proj) -nologo -v q
    if ($LASTEXITCODE -ne 0) { Write-Host "build failed ($proj) - nothing was created"; exit 1 }
}
& dotnet.exe run --no-build --project (Join-Path $PSScriptRoot 'MgWfp') -- s320
$rc = $LASTEXITCODE
Write-Host "`n== leftovers check (independent of the program)"
Get-Process ProbeApp, NetServer -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "STILL RUNNING: $($_.Name) $($_.Id)" }
Get-ChildItem 'C:\' -Directory -Filter 'mg-test-wfp-*' -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "STILL EXISTS: $($_.FullName)" }
Write-Host '-- logman query -ets (names only)'; & logman.exe query -ets | Select-String -Pattern 'wfp|WFP' | ForEach-Object { Write-Host $_.Line }
Write-Host '-- netsh wfp capture status'; & netsh.exe wfp capture status
exit $rc
