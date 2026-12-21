<#
.SYNOPSIS
    Cleanly power off all 5 live-lab VMs, detach ISOs/UART logs, remove CTRL-01 Host-Only nic2,
    and optionally restore clean snapshots.
#>
[CmdletBinding()]
param(
    [switch]$RestoreSnapshots,
    [SecureString]$SecurePassword,
    [string]$Username = "gp0067"
)

$ErrorActionPreference = "Stop"
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$vms = @("WS-01", "VER-01", "APP-01", "GW-01", "CTRL-01")
$snapshots = @{
    "GW-01"   = "gw01-c08-ready"
    "VER-01"  = "ver01-c09-ready"
    "APP-01"  = "app01-ip-ready"
    "WS-01"   = "ws01-ip-ready"
    "CTRL-01" = "ctrl01-ip-ready"
}

function Test-VmRunning {
    param([string]$VmName)
    $r = & $vbox list runningvms | Select-String ('"' + [regex]::Escape($VmName) + '"')
    return ($null -ne $r)
}

foreach ($vm in $vms) {
    if (-not (Test-VmRunning -VmName $vm)) { continue }
    Write-Host "[$vm] Sending acpipowerbutton..." -ForegroundColor Cyan
    & $vbox controlvm $vm acpipowerbutton | Out-Null
    $deadline = (Get-Date).AddSeconds(35)
    while ((Get-Date) -lt $deadline) {
        if (-not (Test-VmRunning -VmName $vm)) { break }
        Start-Sleep -Seconds 2
    }
    if (Test-VmRunning -VmName $vm) {
        Write-Warning "[$vm] Force powering off."
        & $vbox controlvm $vm poweroff | Out-Null
        Start-Sleep -Seconds 2
    }
}

foreach ($vm in $vms) {
    if (Test-VmRunning -VmName $vm) { continue }
    & $vbox modifyvm $vm --uart1 off | Out-Null
    & $vbox storageattach $vm --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium none | Out-Null
}
if (-not (Test-VmRunning -VmName "CTRL-01")) {
    & $vbox modifyvm "CTRL-01" --nic2 none | Out-Null
}

if ($RestoreSnapshots) {
    foreach ($vm in $vms) {
        $snap = $snapshots[$vm]
        Write-Host "[$vm] Restoring snapshot '$snap'..." -ForegroundColor Cyan
        & $vbox snapshot $vm restore $snap | Out-Null
    }
}
Write-Host "DONE: All 5 live-lab VMs stopped and cleaned up." -ForegroundColor Green
