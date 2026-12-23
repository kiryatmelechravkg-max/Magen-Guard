<#
 Phase 3 rollback wrapper around tools\MgWfp. DEFAULT = list only. -Execute deletes ONLY objects
 owned by our provider key. Never touches Windows Firewall, BFE, audit policy or foreign providers.
#>
param([switch] $Execute)
$argsList = @('run','--project',(Join-Path $PSScriptRoot 'MgWfp'),'--','rollback')
if ($Execute) { $argsList += '--execute' }
& dotnet.exe @argsList
exit $LASTEXITCODE
