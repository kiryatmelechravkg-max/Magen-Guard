<#
 Phase 3.0 - READ ONLY. Creates no WFP object, changes no firewall/BFE/audit setting.
 Writes artifacts\findings\w0-preflight.md (+ baseline filter dump under artifacts\wfp).
#>
param([string] $OutDir = "$PSScriptRoot\..\artifacts")
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\wfp-common.ps1"
$wfpDir = Join-Path $OutDir 'wfp'; $findDir = Join-Path $OutDir 'findings'
New-Item -ItemType Directory -Force -Path $wfpDir, $findDir | Out-Null
$rows = New-Object System.Collections.Generic.List[object]
function Add-Row($name, $ok, $detail) { $rows.Add([pscustomobject]@{ Check=$name; Ok=$ok; Detail=$detail }); Write-Host ("{0,-6} {1}: {2}" -f $(if($ok){'OK'}else{'FAIL'}), $name, $detail) }

Add-Row 'admin' (Test-MgAdmin) 'elevated PowerShell required'
$os = Get-CimInstance Win32_OperatingSystem
Add-Row 'os' $true ("{0} build {1}" -f $os.Caption, $os.BuildNumber)
$bfe = Get-Service BFE
Add-Row 'BFE running (read only)' ($bfe.Status -eq 'Running') $bfe.Status
Add-Row 'fwpuclnt.dll present' (Test-Path "$env:SystemRoot\System32\fwpuclnt.dll") ''
$fw = Get-NetFirewallProfile | ForEach-Object { "{0}: enabled={1}, in={2}, out={3}" -f $_.Name, $_.Enabled, $_.DefaultInboundAction, $_.DefaultOutboundAction }
Add-Row 'firewall profiles (recorded, not changed)' $true ($fw -join ' | ')
$mgProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -in 'ProbeApp','NetServer' })
Add-Row 'no stray ProbeApp/NetServer' ($mgProcs.Count -eq 0) ("count=" + $mgProcs.Count)

# Engine access via the .NET host (the PowerShell 5.1 host gets 0x32 on this machine - see w0-engine-diag.md).
$st = (& dotnet.exe run --project (Join-Path $PSScriptRoot 'MgWfp') -- state 2>&1 | Out-String)
Add-Row 'engine opened (.NET host, read only)' ($st -match 'engine=open') (($st -split "`r?`n" | Where-Object { $_ -match 'engine=' }) -join ' ')
Add-Row 'our provider absent' ($st -match 'provider=absent') (($st -split "`r?`n" | Where-Object { $_ -match '^provider=' }) -join ' ')
Add-Row 'our sublayer absent' ($st -match 'sublayer=absent') (($st -split "`r?`n" | Where-Object { $_ -match '^sublayer=' }) -join ' ')
Add-Row 'MgWfp cross-check of filter dump' ($st -match 'filters_ours=0') (($st -split "`r?`n" | Where-Object { $_ -match 'filters_total' }) -join ' ')

try { $dump = Get-MgFilterDump (Join-Path $wfpDir 'baseline-filters.xml') } catch { Add-Row 'baseline filter dump' $false $_.Exception.Message; $dump = @{Total=0;ParsedItems=0;ParsedWithId=0;Ours=@();Raw=''} }
Add-Row 'baseline filter dump' ($dump.Total -gt 0) ("filters={0}, parsed items={1}, with id={2}" -f $dump.Total, $dump.ParsedItems, $dump.ParsedWithId)
Add-Row 'dump parser self-check (ids parsed = filterKey count)' ($dump.ParsedWithId -eq $dump.Total) ("{0} vs {1}" -f $dump.ParsedWithId, $dump.Total)
Add-Row 'no filters of ours in baseline' ($dump.Ours.Count -eq 0) ("count=" + $dump.Ours.Count)
$provKeys = [regex]::Matches($dump.Raw, '<providerKey>\{?([0-9a-fA-F-]{36})') | ForEach-Object { $_.Groups[1].Value.ToLower() } | Sort-Object -Unique
Add-Row 'distinct providers referenced by existing filters' $true (($provKeys -join ', '))

$cap = (& netsh.exe wfp capture 2>&1 | Out-String)
Add-Row 'netsh wfp capture available (help only, not started)' ($cap -match 'start') ''

# Port selection mechanism: show an ephemeral loopback port (bound and released immediately).
$l = New-Object System.Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l.Start(); $port = $l.LocalEndpoint.Port; $l.Stop()
Add-Row 'sample free loopback test port (mechanism demo; real port chosen in 3.2 and shown first)' $true $port

# Internet connectivity control (ordinary outbound connection; informational)
$net = 'unknown'
try { $c = New-Object Net.Sockets.TcpClient; $a = $c.BeginConnect('1.1.1.1', 443, $null, $null); $net = if ($a.AsyncWaitHandle.WaitOne(4000) -and $c.Connected) { 'connected' } else { 'no connection within 4 s' }; $c.Close() } catch { $net = 'error: ' + $_.Exception.Message }
Add-Row 'internet control 1.1.1.1:443 (informational)' $true $net

$fail = @($rows | Where-Object { -not $_.Ok })
$verdict = if ($fail.Count -eq 0) { 'READY for 3.1 (all checks OK)' } else { 'NOT READY: ' + (($fail | ForEach-Object Check) -join '; ') }
$md = @("# 3.0 - Preflight (read only)", "", "Verdict: **$verdict**", "", "| check | ok | detail |", "|---|---|---|")
foreach ($r in $rows) { $md += ("| {0} | {1} | {2} |" -f $r.Check, $r.Ok, ($r.Detail -replace '\|','/')) }
$md += ""; $md += "No WFP object was created and no firewall/BFE/audit setting was changed by this script."
Set-Content -LiteralPath (Join-Path $findDir 'w0-preflight.md') -Value $md -Encoding UTF8
Write-Host "`nVerdict: $verdict"; Write-Host "Report: $(Join-Path $findDir 'w0-preflight.md')"
if ($fail.Count -gt 0) { exit 1 }
