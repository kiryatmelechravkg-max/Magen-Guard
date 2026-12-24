<#
 Phase 3.1 - rollback proof. Creates ONLY dynamic provider+sublayer objects (no filters) and removes them
 in six ways. Needs an elevated PowerShell. Report: artifacts\findings\w31-rollback.md
 EMERGENCY (always safe to run):  powershell -File .\tools\wfp-rollback.ps1 -Execute
#>
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'Run from an elevated PowerShell.'; exit 2 }
Write-Host 'EMERGENCY COMMAND: powershell -File .\tools\wfp-rollback.ps1 -Execute'
& dotnet.exe build (Join-Path $PSScriptRoot 'MgWfp') -nologo -v q
if ($LASTEXITCODE -ne 0) { Write-Host 'build failed - nothing was created'; exit 1 }
& dotnet.exe run --no-build --project (Join-Path $PSScriptRoot 'MgWfp') -- r-suite
exit $LASTEXITCODE
