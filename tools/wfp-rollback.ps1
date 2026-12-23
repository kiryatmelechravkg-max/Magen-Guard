<#
 Phase 3 rollback. Removes ONLY objects that belong to the Magen Guard POC provider key
 (filters whose providerKey is ours, then our sublayer, then our provider).
 DEFAULT = list only, changes nothing. Pass -Execute to delete.
 Never touches Windows Firewall rules/profiles, BFE, audit policy or any foreign provider.
#>
param([switch] $Execute, [string] $OutDir = "$PSScriptRoot\..\artifacts\wfp")
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\wfp-common.ps1"
if (-not (Test-MgAdmin)) { Write-Host 'Run from an elevated PowerShell.'; exit 2 }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$dump = Get-MgFilterDump (Join-Path $OutDir 'rollback-filters.xml')
$engine = Open-MgEngine
try {
  Write-Host ("filters total={0}, ours={1}, provider={2}, sublayer={3}" -f $dump.Total, $dump.Ours.Count, (Get-MgObjectState $engine 'provider'), (Get-MgObjectState $engine 'sublayer'))
  if (-not $Execute) { Write-Host 'LIST ONLY (no -Execute). Nothing changed.'; exit 0 }
  foreach ($id in $dump.Ours) {
    $rc = [MgFwp]::FwpmFilterDeleteById0($engine, $id)
    Write-Host ('delete filter {0}: 0x{1:X8}' -f $id, $rc)
  }
  $g = $MgSublayerKey; $rc = [MgFwp]::FwpmSubLayerDeleteByKey0($engine, [ref]$g); Write-Host ('delete sublayer: 0x{0:X8}' -f $rc)
  $g = $MgProviderKey; $rc = [MgFwp]::FwpmProviderDeleteByKey0($engine, [ref]$g); Write-Host ('delete provider: 0x{0:X8}' -f $rc)
  $after = Get-MgFilterDump (Join-Path $OutDir 'rollback-filters-after.xml')
  Write-Host ("after: ours={0}, provider={1}, sublayer={2}" -f $after.Ours.Count, (Get-MgObjectState $engine 'provider'), (Get-MgObjectState $engine 'sublayer'))
} finally { [void][MgFwp]::FwpmEngineClose0($engine) }
