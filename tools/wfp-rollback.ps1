<#
 Phase 3 rollback wrapper around tools\MgWfp. DEFAULT = list only. -Execute deletes ONLY objects
 owned by our provider key. Never touches Windows Firewall, BFE, audit policy or foreign providers.
 (MG_NOBUILD=1 skips the build step; used by the 3.1 suite so it does not rebuild itself.)
#>
param([switch] $Execute)
$argsList = @('run')
if ($env:MG_NOBUILD) { $argsList += '--no-build' }
$argsList += @('--project',(Join-Path $PSScriptRoot 'MgWfp'),'--','rollback')
if ($Execute) { $argsList += '--execute' }
& dotnet.exe @argsList
exit $LASTEXITCODE
