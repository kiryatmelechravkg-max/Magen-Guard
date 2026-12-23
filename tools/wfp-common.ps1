# Shared helpers for Phase 3 (WFP). READ-ONLY unless a caller explicitly deletes.
# Our objects (provider + sublayer) have fixed keys. Nothing else is ever touched.
$MgProviderKey = [Guid]'8ab45476-6864-4b0f-ab8a-6a6e4981a4d9'
$MgSublayerKey = [Guid]'f85f17d7-7a5d-4afe-9e03-297ff96e36ec'

if (-not ('MgFwp' -as [type])) {
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class MgFwp {
  [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineOpen0(string server, uint authn, IntPtr ident, IntPtr session, out IntPtr h);
  [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr h);
  [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderGetByKey0(IntPtr h, ref Guid key, out IntPtr p);
  [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerGetByKey0(IntPtr h, ref Guid key, out IntPtr p);
  [DllImport("fwpuclnt.dll")] public static extern void FwpmFreeMemory0(ref IntPtr p);
  [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteById0(IntPtr h, ulong id);
  [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr h, ref Guid key);
  [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr h, ref Guid key);
}
'@
}

function Test-MgAdmin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Open-MgEngine {
  # Try RPC_C_AUTHN_WINNT (10) first, then RPC_C_AUTHN_DEFAULT; report every code if all fail.
  $codes = @()
  foreach ($authn in @([uint32]10, [uint32]4294967295)) {
    $h = [IntPtr]::Zero
    $rc = [MgFwp]::FwpmEngineOpen0($null, $authn, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$h)
    if ($rc -eq 0) { return $h }
    $codes += ('authn={0}: 0x{1:X8}' -f $authn, $rc)
  }
  throw ('FwpmEngineOpen0 failed: ' + ($codes -join '; '))
}

# Returns 'present', 'absent' or 'error 0x...' for our provider / sublayer (read-only lookups).
function Get-MgObjectState([IntPtr]$engine, [string]$kind) {
  $p = [IntPtr]::Zero
  if ($kind -eq 'provider') { $g = $MgProviderKey; $rc = [MgFwp]::FwpmProviderGetByKey0($engine, [ref]$g, [ref]$p) }
  else { $g = $MgSublayerKey; $rc = [MgFwp]::FwpmSubLayerGetByKey0($engine, [ref]$g, [ref]$p) }
  if ($rc -eq 0) { [MgFwp]::FwpmFreeMemory0([ref]$p); return 'present' }
  if ($rc -eq 0x80320005 -or $rc -eq 0x80320007) { return 'absent' }
  return ('error 0x{0:X8}' -f $rc)
}

# Dump all filters with netsh (read-only) and return @{ File; Xml; Total; Ours = list of filterIds whose providerKey is ours; ParseCheck }.
function Get-MgFilterDump([string]$file) {
  & netsh.exe wfp show filters file="$file" | Out-Null
  if (-not (Test-Path -LiteralPath $file)) { throw "netsh wfp show filters produced no file" }
  $raw = Get-Content -LiteralPath $file -Raw
  $total = ([regex]::Matches($raw, '<filterKey>')).Count
  $xml = [xml]$raw
  $items = $xml.SelectNodes("//*[local-name()='filterKey']/parent::*")
  $ours = @(); $parsedWithId = 0
  foreach ($it in $items) {
    $idNode = $it.SelectSingleNode("*[local-name()='filterId']")
    $pk = $it.SelectSingleNode("*[local-name()='providerKey']")
    if ($idNode) { $parsedWithId++ }
    if ($pk -and $idNode -and $pk.InnerText.Trim('{}') -ieq $MgProviderKey.ToString()) { $ours += [uint64]$idNode.InnerText }
  }
  return @{ File=$file; Total=$total; ParsedItems=$items.Count; ParsedWithId=$parsedWithId; Ours=$ours; Raw=$raw }
}
