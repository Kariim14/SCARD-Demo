<#
.SYNOPSIS
    One-command zero-typing M06 deployment & EV-01.2 preflight on GW-01 and VER-01 (NFR-01 safe).
.DESCRIPTION
    Uses VirtualBox serial log files (--uart-mode1 file) and keyboardputstring.
    Adds ZERO NAT/Bridged/Host-Only NICs. Prompts once for gp0067 password in memory only.
    Cleanly powers off VMs, resets UART/ISO, and takes gw01-c08-ready & ver01-c09-ready snapshots.
#>
[CmdletBinding()]
param(
    [string]$IsoPath = "D:\GP0067_Lab\ISOs\gp0067_prototype.iso",
    [string]$ReportsDir = "D:\GP0067_Lab\Reports",
    [string]$Username = "gp0067",
    [SecureString]$SecurePassword,
    [int]$BootWaitSeconds = 180,
    [switch]$ShowGui,
    [switch]$SkipSnapshots
)

$ErrorActionPreference = "Stop"
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$runCmd = Join-Path $scriptDir "run_vm_cmd.ps1"

if (-not (Test-Path $vbox)) { throw "VBoxManage.exe not found at $vbox" }
if (-not (Test-Path $IsoPath)) { throw "Prototype ISO not found at $IsoPath" }
if (-not (Test-Path $runCmd)) { throw "Helper not found at $runCmd" }
if (-not (Test-Path $ReportsDir)) { New-Item -ItemType Directory -Path $ReportsDir -Force | Out-Null }

$gwLog = Join-Path $ReportsDir "gw01_m06_serial.log"
$verLog = Join-Path $ReportsDir "ver01_m06_serial.log"

function Test-VmRunning {
    param([string]$VmName)
    $running = & $vbox list runningvms | Select-String ('"' + [regex]::Escape($VmName) + '"')
    return ($null -ne $running)
}

function Stop-VmCleanly {
    param([string]$VmName, [SecureString]$Pw)
    if (-not (Test-VmRunning -VmName $VmName)) { return }
    Write-Host "[$VmName] Sending graceful sudo poweroff..." -ForegroundColor Cyan
    try {
        & $vbox controlvm $VmName keyboardputstring "sudo -k -S poweroff" | Out-Null
        Start-Sleep -Milliseconds 120
        & $vbox controlvm $VmName keyboardputscancode 1c 9c | Out-Null
        Start-Sleep -Milliseconds 800
        $b = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Pw)
        try {
            $p = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($b)
            & $vbox controlvm $VmName keyboardputstring $p | Out-Null
            Start-Sleep -Milliseconds 120
            & $vbox controlvm $VmName keyboardputscancode 1c 9c | Out-Null
        } finally {
            $p = $null
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b)
        }
    } catch {
        Write-Warning "[$VmName] Could not send keyboard poweroff: $_"
    }

    $deadline = (Get-Date).AddSeconds(45)
    while ((Get-Date) -lt $deadline) {
        if (-not (Test-VmRunning -VmName $VmName)) {
            Write-Host "[$VmName] Powered off cleanly." -ForegroundColor Green
            return
        }
        Start-Sleep -Seconds 2
    }
    Write-Warning "[$VmName] Sending acpipowerbutton fallback..."
    & $vbox controlvm $VmName acpipowerbutton | Out-Null
    $deadline2 = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline2) {
        if (-not (Test-VmRunning -VmName $VmName)) {
            Write-Host "[$VmName] Powered off via ACPI." -ForegroundColor Green
            return
        }
        Start-Sleep -Seconds 2
    }
    Write-Warning "[$VmName] Still running after ACPI timeout; force powering off."
    & $vbox controlvm $VmName poweroff | Out-Null
    Start-Sleep -Seconds 3
}

# Pre-checks: both VMs must be powered off
foreach ($vm in @("GW-01", "VER-01")) {
    if (Test-VmRunning -VmName $vm) {
        throw "VM '$vm' is already RUNNING. Shut it down cleanly before running auto_deploy_m06.ps1."
    }
}

if ($SecurePassword) {
    $securePw = $SecurePassword
} else {
    $securePw = Read-Host "Enter password for VM user '$Username' (used once in memory, never logged)" -AsSecureString
}
$startType = if ($ShowGui) { "gui" } else { "headless" }
$gwPassed = $false
$verPassed = $false

try {
    # Clear previous serial logs
    foreach ($lp in @($gwLog, $verLog)) {
        if (Test-Path $lp) { Remove-Item -Path $lp -Force }
    }

    # Configure serial log file, 1 vCPU (NEM stability), & attach prototype ISO (zero extra NICs!)
    foreach ($pair in @(@{ Name = "GW-01"; Log = $gwLog }, @{ Name = "VER-01"; Log = $verLog })) {
        Write-Host "[$($pair.Name)] Configuring serial log + prototype ISO (1 vCPU for Windows NEM stability)..." -ForegroundColor Cyan
        & $vbox modifyvm $pair.Name --cpus 1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to set --cpus 1 on $($pair.Name)" }
        & $vbox modifyvm $pair.Name --uart1 0x3F8 4 --uart-mode1 file $pair.Log | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to configure UART1 on $($pair.Name)" }
        & $vbox storageattach $pair.Name --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium $IsoPath | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to attach ISO on $($pair.Name)" }
    }

    # 1. Start GW-01 and run install + EV-01.2 preflight
    Write-Host "=== [1/2] Starting GW-01 ($startType, 1024 MB) ===" -ForegroundColor Yellow
    & $vbox startvm "GW-01" --type $startType | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to start GW-01" }

    & $runCmd -VmName "GW-01" -Username $Username -SecurePassword $securePw -LogPath $gwLog `
        -LoginFirst -BootWaitSeconds $BootWaitSeconds -TimeoutSeconds 300 `
        -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_proto && (mountpoint -q /mnt/gp0067_proto || mount -o ro /dev/sr0 /mnt/gp0067_proto) && cp /mnt/gp0067_proto/deploy/m06_run_gw01.sh /tmp/m06_run_gw01.sh && bash /tmp/m06_run_gw01.sh'" `
        -SendSudoPassword `
        -PassMarker "===GP0067_RESULT:GW01:PASS===" `
        -FailMarker "===GP0067_RESULT:GW01:FAIL:\d+==="
    if ($LASTEXITCODE -ne 0) { throw "GW-01 automated M06 deployment failed." }
    $gwPassed = $true

    # 2. Keep GW-01 running and start VER-01 (total slice = 2 GB RAM)
    Write-Host "=== [2/2] Starting VER-01 ($startType, 1024 MB; total slice 2 GB) ===" -ForegroundColor Yellow
    & $vbox startvm "VER-01" --type $startType | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to start VER-01" }

    & $runCmd -VmName "VER-01" -Username $Username -SecurePassword $securePw -LogPath $verLog `
        -LoginFirst -BootWaitSeconds $BootWaitSeconds -TimeoutSeconds 300 `
        -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_proto && (mountpoint -q /mnt/gp0067_proto || mount -o ro /dev/sr0 /mnt/gp0067_proto) && cp /mnt/gp0067_proto/deploy/m06_run_ver01.sh /tmp/m06_run_ver01.sh && bash /tmp/m06_run_ver01.sh'" `
        -SendSudoPassword `
        -PassMarker "===GP0067_RESULT:VER01:PASS===" `
        -FailMarker "===GP0067_RESULT:VER01:FAIL:\d+==="
    if ($LASTEXITCODE -ne 0) { throw "VER-01 automated M06 deployment failed." }
    $verPassed = $true
} finally {
    # Always shut down VMs cleanly and detach temporary UART/ISO
    Stop-VmCleanly -VmName "VER-01" -Pw $securePw
    Stop-VmCleanly -VmName "GW-01" -Pw $securePw

    foreach ($vm in @("GW-01", "VER-01")) {
        if (-not (Test-VmRunning -VmName $vm)) {
            & $vbox modifyvm $vm --uart1 off | Out-Null
            & $vbox storageattach $vm --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium none | Out-Null
        }
    }
}

if ($gwPassed -and $verPassed -and -not $SkipSnapshots) {
    Write-Host "Taking clean post-M06 snapshots..." -ForegroundColor Cyan
    & $vbox snapshot "GW-01" take "gw01-c08-ready" --description "C08 deployed offline + EV-01.2 gw01 preflight passed" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to snapshot GW-01" }
    & $vbox snapshot "VER-01" take "ver01-c09-ready" --description "C09 deployed offline + EV-01.2 ver01 preflight passed" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to snapshot VER-01" }
}

Write-Host ""
Write-Host "=== M06 AUTO-DEPLOY COMPLETE ===" -ForegroundColor Green
Write-Host "GW-01 log : $gwLog"
Write-Host "VER-01 log: $verLog"
if ($gwPassed -and $verPassed -and -not $SkipSnapshots) {
    Write-Host "Snapshots : gw01-c08-ready, ver01-c09-ready"
}
