<#
 Phase 3.1b - canary filter proof. ONE filter, action PERMIT only, can never match
 (app id of a file that does not exist AND remote 127.0.0.1 AND remote port 1). Dynamic session, our sublayer.
 Needs an elevated PowerShell. Report: artifacts\findings\w31b-canary.md
 EMERGENCY (always safe):  powershell -File .\tools\wfp-rollback.ps1 -Execute
#>
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'Run from an elevated PowerShell.'; exit 2 }
Write-Host 'EMERGENCY COMMAND: powershell -File .\tools\wfp-rollback.ps1 -Execute'
& dotnet.exe build (Join-Path $PSScriptRoot 'MgWfp') -nologo -v q
if ($LASTEXITCODE -ne 0) { Write-Host 'build failed - nothing was created'; exit 1 }
& dotnet.exe run --no-build --project (Join-Path $PSScriptRoot 'MgWfp') -- b-suite
exit $LASTEXITCODE
