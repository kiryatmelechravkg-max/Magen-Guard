<#
.SYNOPSIS
  Captures system state that Magen Guard may change: file ACLs, WFP filters, AppContainer profiles.

.DESCRIPTION
  Used before and after every enforcement test. compare-snapshots.ps1 shows what differs.
  WFP capture needs an elevated prompt. ACL and AppContainer capture do not.

.EXAMPLE
  .\snapshot.ps1 -OutDir C:\MGSnap\before -AclPaths C:\MGTest\allowed,C:\MGTest\forbidden
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $OutDir,
    [string[]] $AclPaths = @(),
    [switch] $SkipWfp,
    [switch] $SkipAppContainer
)

$ErrorActionPreference = 'Stop'

# With 'powershell -File' a comma list arrives as ONE string, so several paths can also be given joined by '|'
# ('|' cannot appear in a Windows path).
$AclPaths = @($AclPaths | ForEach-Object { $_ -split '\|' } | Where-Object { $_ })

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# ---- ACL snapshot (icacls /save, recursive) -------------------------------------------------
$aclDir = Join-Path $OutDir 'acl'
New-Item -ItemType Directory -Force -Path $aclDir | Out-Null

$manifest = @()
$index = 0
foreach ($p in $AclPaths) {
    $full = (Resolve-Path -LiteralPath $p).Path
    $file = Join-Path $aclDir ('{0:D3}.txt' -f $index)
    & icacls.exe $full /save $file /t /c /q | Out-Null
    if (-not (Test-Path -LiteralPath $file)) { throw "icacls did not produce an ACL file for '$full'" }
    $manifest += [pscustomobject]@{ index = $index; path = $full }
    $index++
}
$manifestJson = ConvertTo-Json -InputObject @($manifest)
Set-Content -LiteralPath (Join-Path $aclDir 'manifest.json') -Value $manifestJson -Encoding UTF8

# ---- WFP snapshot ---------------------------------------------------------------------------
if (-not $SkipWfp) {
    $wfpFile = Join-Path $OutDir 'wfp-filters.xml'
    & netsh.exe wfp show filters file="$wfpFile" | Out-Null
    if (-not (Test-Path -LiteralPath $wfpFile)) {
        throw 'netsh did not produce a WFP filter dump. Run this from an elevated prompt, or use -SkipWfp.'
    }
}

# ---- AppContainer residue snapshot ----------------------------------------------------------
if (-not $SkipAppContainer) {
    $mapKey = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings'
    $rows = New-Object System.Collections.Generic.List[string]
    if (Test-Path $mapKey) {
        foreach ($k in Get-ChildItem $mapKey) {
            $moniker = (Get-ItemProperty -LiteralPath $k.PSPath).Moniker
            $rows.Add(('{0}{1}{2}' -f $k.PSChildName, "`t", $moniker))
        }
    }
    $rows.Sort()
    [System.IO.File]::WriteAllLines((Join-Path $OutDir 'appcontainer-mappings.txt'), [string[]]$rows.ToArray())

    $packages = New-Object System.Collections.Generic.List[string]
    $packagesRoot = Join-Path $env:LOCALAPPDATA 'Packages'
    if (Test-Path $packagesRoot) {
        foreach ($d in Get-ChildItem -LiteralPath $packagesRoot -Directory) { $packages.Add($d.Name) }
    }
    $packages.Sort()
    [System.IO.File]::WriteAllLines((Join-Path $OutDir 'appcontainer-packages.txt'), [string[]]$packages.ToArray())
}

$meta = [ordered]@{
    createdUtc = (Get-Date).ToUniversalTime().ToString('o')
    machine    = $env:COMPUTERNAME
    aclPaths   = @($AclPaths)
    wfp        = (-not $SkipWfp.IsPresent)
    appContainer = (-not $SkipAppContainer.IsPresent)
}
Set-Content -LiteralPath (Join-Path $OutDir 'meta.json') -Value (ConvertTo-Json -InputObject $meta) -Encoding UTF8
Write-Output "Snapshot written to $OutDir"
