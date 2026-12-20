<#
.SYNOPSIS
  Compares two snapshots made by snapshot.ps1.

.DESCRIPTION
  Exit code 0 = identical, 1 = differences (printed), 2 = the snapshots cannot be compared.
  For WFP, filters are matched by filterKey and compared on a normalized signature that ignores volatile
  fields (numeric filterId, effectiveWeight). Use -WfpProviderKey to restrict the comparison to the filters
  of one provider (for example Magen Guard's own provider), which removes noise from unrelated system filters.

  NOTE: the XML layout assumed here (//filters/item with filterKey, displayData/name, providerKey, layerKey,
  subLayerKey, action/type, filterCondition) comes from knowledge of 'netsh wfp show filters' output and has
  not yet been verified on a real machine. See README, "Open verification items".
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Before,
    [Parameter(Mandatory)] [string] $After,
    [string] $WfpProviderKey
)

$ErrorActionPreference = 'Stop'
$diffs = New-Object System.Collections.Generic.List[string]

function Read-Lines([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    return @(Get-Content -LiteralPath $path)
}

function Get-Text($node, [string]$xpath) {
    $n = $node.SelectSingleNode($xpath)
    if ($null -eq $n) { return '' }
    return $n.InnerText.Trim()
}

function Get-WfpSignatures([string]$file, [string]$providerKey) {
    $result = @{}
    if (-not (Test-Path -LiteralPath $file)) { return $result }
    $xml = New-Object System.Xml.XmlDocument
    $xml.Load($file)
    foreach ($item in $xml.SelectNodes('//filters/item')) {
        $key = Get-Text $item 'filterKey'
        if ([string]::IsNullOrEmpty($key)) { continue }
        $provider = Get-Text $item 'providerKey'
        if ($providerKey -and ($provider -ne $providerKey)) { continue }

        $cond = $item.SelectSingleNode('filterCondition')
        $condText = if ($null -ne $cond) { ($cond.InnerXml -replace '\s+', ' ').Trim() } else { '' }

        $sig = @(
            (Get-Text $item 'displayData/name'),
            $provider,
            (Get-Text $item 'layerKey'),
            (Get-Text $item 'subLayerKey'),
            (Get-Text $item 'action/type'),
            $condText
        ) -join '|'
        $result[$key] = $sig
    }
    return $result
}

# ---- meta sanity ----------------------------------------------------------------------------
foreach ($d in @($Before, $After)) {
    if (-not (Test-Path -LiteralPath (Join-Path $d 'meta.json'))) {
        Write-Output "Not a snapshot folder: $d"
        exit 2
    }
}

# ---- ACL ------------------------------------------------------------------------------------
$mBefore = @(Get-Content -LiteralPath (Join-Path $Before 'acl\manifest.json') -Raw | ConvertFrom-Json)
$mAfter  = @(Get-Content -LiteralPath (Join-Path $After  'acl\manifest.json') -Raw | ConvertFrom-Json)

$pathsBefore = @($mBefore | ForEach-Object { $_.path })
$pathsAfter  = @($mAfter  | ForEach-Object { $_.path })
if (($pathsBefore -join '|') -ne ($pathsAfter -join '|')) {
    Write-Output 'ACL snapshots cover different paths; they cannot be compared.'
    exit 2
}

foreach ($entry in $mBefore) {
    $name = '{0:D3}.txt' -f $entry.index
    $a = Read-Lines (Join-Path $Before "acl\$name")
    $b = Read-Lines (Join-Path $After  "acl\$name")
    if ($a.Count -eq 0 -and $b.Count -eq 0) { continue }
    $cmp = Compare-Object -ReferenceObject $a -DifferenceObject $b
    foreach ($c in @($cmp)) {
        if ($null -eq $c) { continue }
        $side = if ($c.SideIndicator -eq '<=') { 'before' } else { 'after' }
        $diffs.Add("[acl] $($entry.path): only in $side : $($c.InputObject)")
    }
}

# ---- WFP ------------------------------------------------------------------------------------
$wfpBefore = Join-Path $Before 'wfp-filters.xml'
$wfpAfter  = Join-Path $After  'wfp-filters.xml'
$haveB = Test-Path -LiteralPath $wfpBefore
$haveA = Test-Path -LiteralPath $wfpAfter
if ($haveB -ne $haveA) {
    Write-Output 'Only one snapshot contains a WFP dump; they cannot be compared.'
    exit 2
}
if ($haveB) {
    $sb = Get-WfpSignatures $wfpBefore $WfpProviderKey
    $sa = Get-WfpSignatures $wfpAfter  $WfpProviderKey
    foreach ($k in $sb.Keys) {
        if (-not $sa.ContainsKey($k)) { $diffs.Add("[wfp] removed filter $k : $($sb[$k])") }
        elseif ($sa[$k] -ne $sb[$k])  { $diffs.Add("[wfp] changed filter $k : '$($sb[$k])' -> '$($sa[$k])'") }
    }
    foreach ($k in $sa.Keys) {
        if (-not $sb.ContainsKey($k)) { $diffs.Add("[wfp] added filter $k : $($sa[$k])") }
    }
}

# ---- AppContainer ---------------------------------------------------------------------------
foreach ($f in @('appcontainer-mappings.txt', 'appcontainer-packages.txt')) {
    $a = Read-Lines (Join-Path $Before $f)
    $b = Read-Lines (Join-Path $After  $f)
    if ($a.Count -eq 0 -and $b.Count -eq 0) { continue }
    foreach ($c in @(Compare-Object -ReferenceObject $a -DifferenceObject $b)) {
        if ($null -eq $c) { continue }
        $side = if ($c.SideIndicator -eq '<=') { 'before' } else { 'after' }
        $diffs.Add("[appcontainer] $f : only in $side : $($c.InputObject)")
    }
}

if ($diffs.Count -gt 0) {
    $diffs | ForEach-Object { Write-Output $_ }
    exit 1
}
Write-Output 'IDENTICAL'
exit 0
