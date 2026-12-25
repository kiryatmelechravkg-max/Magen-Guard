<#
 Phase 3 rollback wrapper around tools\MgWfp. DEFAULT = list only. -Execute deletes ONLY objects
 owned by our provider key. Never touches Windows Firewall, BFE, audit policy or foreign providers.
 -StopCapture additionally runs `netsh wfp capture stop` (only use it for a capture started by the POC).
 (MG_NOBUILD=1 skips the build step; used by the test suites so they do not rebuild themselves.)
#>
param([switch] $Execute, [switch] $StopCapture)
$argsList = @('run')
if ($env:MG_NOBUILD) { $argsList += '--no-build' }
$argsList += @('--project',(Join-Path $PSScriptRoot 'MgWfp'),'--','rollback')
if ($Execute) { $argsList += '--execute' }
& dotnet.exe @argsList
$rc = $LASTEXITCODE
if ($StopCapture) { Write-Host '== netsh wfp capture stop'; & netsh.exe wfp capture stop }
exit $rc
