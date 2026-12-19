<#
.SYNOPSIS
    Attach or detach gp0067_prototype.iso on SATA port 1 of a powered-off VirtualBox VM.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$VmName,
    [string]$IsoPath = "D:\GP0067_Lab\ISOs\gp0067_prototype.iso",
    [switch]$Detach
)

$ErrorActionPreference = "Stop"
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
if (-not (Test-Path $vbox)) { throw "VBoxManage.exe not found at $vbox" }

$exists = & $vbox list vms | Select-String ('"' + [regex]::Escape($VmName) + '"')
if (-not $exists) { throw "VM '$VmName' not found." }

$running = & $vbox list runningvms | Select-String ('"' + [regex]::Escape($VmName) + '"')
if ($running) { throw "VM '$VmName' is RUNNING. Shut it down cleanly first." }

if ($Detach) {
    & $vbox storageattach $VmName --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium none
    if ($LASTEXITCODE -ne 0) { throw "Failed to detach DVD drive from $VmName" }
    Write-Output "Detached ISO from $VmName (SATA-1-0=none)"
} else {
    if (-not (Test-Path $IsoPath)) { throw "ISO not found: $IsoPath" }
    & $vbox storageattach $VmName --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium $IsoPath
    if ($LASTEXITCODE -ne 0) { throw "Failed to attach ISO to $VmName" }
    Write-Output "Attached $IsoPath to $VmName (SATA-1-0)"
}
