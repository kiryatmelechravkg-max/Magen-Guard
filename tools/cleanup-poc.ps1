# Removes leftovers of an interrupted POC test run. Run from an elevated PowerShell. Safe to run repeatedly.
$ErrorActionPreference = 'Continue'

Write-Host '== stray test processes'
Get-CimInstance Win32_Process -Filter "Name='dotnet.exe'" |
    Where-Object { $_.CommandLine -match 'ProbeApp|NetServer|testhost' } |
    ForEach-Object { Write-Host "killing $($_.ProcessId): $($_.CommandLine)"; Stop-Process -Id $_.ProcessId -Force }

Get-Process ProbeApp, NetServer -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "killing $($_.Name) $($_.Id)"; Stop-Process -Id $_.Id -Force }

Write-Host '== file trace session'
logman stop mgdiag -ets 2>$null | Out-Null

Write-Host '== scheduled tasks'
schtasks /query /fo csv /nh 2>$null | ForEach-Object {
    $name = ($_ -split '","')[0].Trim('"')
    if ($name -match 'MagenGuardPoc|MagenGuardCtl') { Write-Host "deleting $name"; schtasks /delete /tn $name /f | Out-Null }
}

Write-Host '== persistence leftovers'
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'MagenGuardPocTest' -ErrorAction SilentlyContinue
Remove-Item (Join-Path ([Environment]::GetFolderPath('Startup')) 'mg-poc-test.cmd') -Force -ErrorAction SilentlyContinue

Write-Host '== AppContainer profiles named mg.test.*'
Add-Type -Namespace Mg -Name Ud -MemberDefinition '[DllImport("userenv.dll", CharSet=CharSet.Unicode)] public static extern int DeleteAppContainerProfile(string name);'
$map = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings'
if (Test-Path $map) {
    Get-ChildItem $map | ForEach-Object {
        $m = (Get-ItemProperty $_.PSPath).Moniker
        if ($m -like 'mg.test.*') { Write-Host "deleting profile $m"; [Mg.Ud]::DeleteAppContainerProfile($m) | Out-Null }
    }
}

Write-Host '== test folders'
Get-ChildItem 'C:\' -Directory -Filter 'mg-test-*' -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "removing $($_.FullName)"
    icacls $_.FullName /reset /t /c /q | Out-Null
    Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host 'done'
