<#
 Phase 3.0 diagnostic - READ ONLY. Only tries to OPEN and CLOSE a WFP engine handle in several call forms.
 Creates no WFP object. Writes artifacts\findings\w0-engine-diag.md
#>
$ErrorActionPreference = 'Continue'
$out = Join-Path $PSScriptRoot '..\artifacts\findings'; New-Item -ItemType Directory -Force -Path $out | Out-Null
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class MgDiag {
  [DllImport("fwpuclnt.dll", CharSet=CharSet.Unicode, EntryPoint="FwpmEngineOpen0")]
  public static extern uint OpenW(string server, uint authn, IntPtr ident, IntPtr session, out IntPtr h);
  [DllImport("fwpuclnt.dll", EntryPoint="FwpmEngineClose0")] public static extern uint Close(IntPtr h);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr GetModuleHandle(string n);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] public static extern uint GetModuleFileName(IntPtr m, System.Text.StringBuilder sb, uint n);
  [DllImport("kernel32.dll")] public static extern uint GetLastError();
}
'@
$lines = @('# 3.0 engine-open diagnostic (read only)', '')
$lines += "PS version: $($PSVersionTable.PSVersion); 64-bit process: $([Environment]::Is64BitProcess); 64-bit OS: $([Environment]::Is64BitOperatingSystem)"
$lines += "Host exe: $((Get-Process -Id $PID).Path)"
$lines += ''
$lines += '| server | authn | session | result |'; $lines += '|---|---|---|---|'
$sess = [Runtime.InteropServices.Marshal]::AllocHGlobal(256)
for ($i=0; $i -lt 256; $i++) { [Runtime.InteropServices.Marshal]::WriteByte($sess, $i, 0) }
foreach ($srv in @($null, '', '.')) {
  foreach ($authn in @([uint32]10, [uint32]4294967295, [uint32]9, [uint32]16, [uint32]0)) {
    foreach ($sn in @('null','zeroed-struct')) {
      $h = [IntPtr]::Zero
      $sp = if ($sn -eq 'null') { [IntPtr]::Zero } else { $sess }
      $rc = [MgDiag]::OpenW($srv, $authn, [IntPtr]::Zero, $sp, [ref]$h)
      if ($rc -eq 0) { [void][MgDiag]::Close($h) }
      $lines += ('| {0} | {1} | {2} | 0x{3:X8} |' -f $(if($null -eq $srv){'null'}else{"'$srv'"}), $authn, $sn, $rc)
    }
  }
}
$m = [MgDiag]::GetModuleHandle('fwpuclnt.dll'); $sb = New-Object Text.StringBuilder 520
if ($m -ne [IntPtr]::Zero) { [void][MgDiag]::GetModuleFileName($m, $sb, 520) }
$lines += ''; $lines += "Loaded fwpuclnt.dll: $($sb.ToString())"
$lines += "BFE: $((Get-Service BFE).Status); MpsSvc: $((Get-Service MpsSvc).Status)"
$lines += "netsh wfp show state works: $(& netsh wfp show filters file=$env:TEMP\mgdiag-f.xml | Select-Object -First 1)"
Remove-Item "$env:TEMP\mgdiag-f.xml" -ErrorAction SilentlyContinue
$lines | Set-Content -LiteralPath (Join-Path $out 'w0-engine-diag.md') -Encoding UTF8
$lines | ForEach-Object { Write-Host $_ }
