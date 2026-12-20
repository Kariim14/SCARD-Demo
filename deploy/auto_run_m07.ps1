<#
.SYNOPSIS
    Automated zero-typing M07 local D16 prototype run (4 GB 4-VM slice, 1 vCPU each under Windows NEM).
.DESCRIPTION
    Slice: APP-01 (1024 MB) + GW-01 (1024 MB) + WS-01 (1024 MB) + VER-01 (1024 MB) = 4 GB RAM.
    Zero NAT/Bridged/Host-Only NICs (NFR-01). No manual typing.
    Always restores GW-01 -> gw01-c08-ready and VER-01 -> ver01-c09-ready on exit so clean snapshots stay pristine.
    Writes sanitized evidence manifest to evidence/m07_local_prototype_manifest.json (zero secrets).
#>
[CmdletBinding()]
param(
    [string]$IsoPath = "D:\GP0067_Lab\ISOs\gp0067_prototype.iso",
    [string]$ReportsDir = "D:\GP0067_Lab\Reports",
    [string]$ManifestOut = "D:\college\7th Term\Project I\gp0067_prototype\evidence\m07_local_prototype_manifest.json",
    [string]$Username = "gp0067",
    [SecureString]$SecurePassword,
    [int]$BootWaitSeconds = 180
)

$ErrorActionPreference = "Stop"
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$runCmd = Join-Path $scriptDir "run_vm_cmd.ps1"

$vms = @("APP-01", "GW-01", "WS-01", "VER-01")
$logs = @{
    "APP-01" = Join-Path $ReportsDir "m07_app01_serial.log"
    "GW-01"  = Join-Path $ReportsDir "m07_gw01_serial.log"
    "WS-01"  = Join-Path $ReportsDir "m07_ws01_serial.log"
    "VER-01" = Join-Path $ReportsDir "m07_ver01_serial.log"
}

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
    } catch { }

    $deadline = (Get-Date).AddSeconds(40)
    while ((Get-Date) -lt $deadline) {
        if (-not (Test-VmRunning -VmName $VmName)) {
            Write-Host "[$VmName] Powered off cleanly." -ForegroundColor Green
            return
        }
        Start-Sleep -Seconds 2
    }
    & $vbox controlvm $VmName acpipowerbutton | Out-Null
    $deadline2 = (Get-Date).AddSeconds(45)
    while ((Get-Date) -lt $deadline2) {
        if (-not (Test-VmRunning -VmName $VmName)) {
            Write-Host "[$VmName] Powered off via ACPI." -ForegroundColor Green
            return
        }
        Start-Sleep -Seconds 2
    }
    Write-Warning "[$VmName] Force powering off."
    & $vbox controlvm $VmName poweroff | Out-Null
    Start-Sleep -Seconds 3
}

function Extract-JsonBetweenMarkers {
    param([string]$Path, [string]$StartMarker, [string]$EndMarker)
    $raw = Get-Content -Path $Path -Raw -Encoding UTF8
    $pattern = [regex]::Escape($StartMarker) + "\s*(\{.*?\})\s*" + [regex]::Escape($EndMarker)
    $m = [regex]::Match($raw, $pattern, [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $m.Success) { return $null }
    return ($m.Groups[1].Value | ConvertFrom-Json)
}

if (-not (Test-Path $IsoPath)) { throw "ISO not found: $IsoPath" }
if (-not (Test-Path $ReportsDir)) { New-Item -ItemType Directory -Path $ReportsDir -Force | Out-Null }

foreach ($vm in $vms) {
    if (Test-VmRunning -VmName $vm) { throw "VM '$vm' is already running." }
}

$securePw = if ($SecurePassword) { $SecurePassword } else { Read-Host "Enter password for VM user '$Username' (hidden, memory only)" -AsSecureString }
$startedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
$allPassed = $false

try {
    foreach ($vm in $vms) {
        $lp = $logs[$vm]
        if (Test-Path $lp) { Remove-Item -Path $lp -Force }
        Write-Host "[$vm] Configuring 1 vCPU + UART1 log + read-only ISO (zero extra NICs)..." -ForegroundColor Cyan
        & $vbox modifyvm $vm --cpus 1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to set --cpus 1 on $vm" }
        & $vbox modifyvm $vm --uart1 0x3F8 4 --uart-mode1 file $lp | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to configure UART1 on $vm" }
        & $vbox storageattach $vm --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium $IsoPath | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to attach ISO on $vm" }
    }

    # Boot all 4 VMs in parallel (4 GB total slice, 1 vCPU each) staggered by 5s under Windows HVCI/NEM
    Write-Host "=== [BOOT] Starting GW-01, APP-01, WS-01, VER-01 in parallel (4 GB slice, 1 vCPU each) ===" -ForegroundColor Yellow
    foreach ($vm in @("GW-01", "APP-01", "WS-01", "VER-01")) {
        Write-Host "[$vm] Starting headless..." -ForegroundColor Cyan
        & $vbox startvm $vm --type headless | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to start $vm" }
        Start-Sleep -Seconds 5
    }
    Write-Host "Waiting 130s for all 4 guests to reach login concurrently..." -ForegroundColor Cyan
    Start-Sleep -Seconds 130

    # 1. GW-01 prep (baseline routes + local-demo C07 trust bundle)
    Write-Host "=== [1/8] GW-01 PREP (baseline routes + local-demo C07 trust bundle) ===" -ForegroundColor Yellow
    & $runCmd -VmName "GW-01" -Username $Username -SecurePassword $securePw -LogPath $logs["GW-01"] `
        -LoginFirst -BootWaitSeconds 1 -PostBootGraceSeconds 1 -MaxHandshakeAttempts 10 -TimeoutSeconds 240 -SendSudoPassword `
        -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_proto && (mountpoint -q /mnt/gp0067_proto || mount -o ro /dev/sr0 /mnt/gp0067_proto) && cp /mnt/gp0067_proto/deploy/m07_run_gw01_prep.sh /tmp/m07_run_gw01_prep.sh && bash /tmp/m07_run_gw01_prep.sh'" `
        -PassMarker "===GP0067_RESULT:GW01_PREP:PASS===" -FailMarker "===GP0067_RESULT:GW01_PREP:FAIL:\d+==="
    if ($LASTEXITCODE -ne 0) { throw "GW-01 prep failed" }

    # 2. APP-01 prep (target :8080 + health :8081)
    Write-Host "=== [2/8] APP-01 PREP (target :8080 + health :8081) ===" -ForegroundColor Yellow
    & $runCmd -VmName "APP-01" -Username $Username -SecurePassword $securePw -LogPath $logs["APP-01"] `
        -LoginFirst -BootWaitSeconds 1 -PostBootGraceSeconds 1 -MaxHandshakeAttempts 10 -TimeoutSeconds 180 -SendSudoPassword `
        -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_proto && (mountpoint -q /mnt/gp0067_proto || mount -o ro /dev/sr0 /mnt/gp0067_proto) && cp /mnt/gp0067_proto/deploy/m07_run_app01.sh /tmp/m07_run_app01.sh && bash /tmp/m07_run_app01.sh'" `
        -PassMarker "===GP0067_RESULT:APP01:PASS===" -FailMarker "===GP0067_RESULT:APP01:FAIL:\d+==="
    if ($LASTEXITCODE -ne 0) { throw "APP-01 prep failed" }

    # 3. WS-01 PRE reachability (HTTP 200)
    Write-Host "=== [3/8] WS-01 PRE probe to APP-01:8080 (expecting HTTP 200) ===" -ForegroundColor Yellow
    & $runCmd -VmName "WS-01" -Username $Username -SecurePassword $securePw -LogPath $logs["WS-01"] `
        -LoginFirst -BootWaitSeconds 1 -PostBootGraceSeconds 1 -MaxHandshakeAttempts 10 -TimeoutSeconds 180 -SendSudoPassword `
        -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_proto && (mountpoint -q /mnt/gp0067_proto || mount -o ro /dev/sr0 /mnt/gp0067_proto) && cp /mnt/gp0067_proto/deploy/m07_run_ws01.sh /tmp/m07_run_ws01.sh && bash /tmp/m07_run_ws01.sh pre'" `
        -PassMarker "===GP0067_RESULT:WS01_PRE:PASS===" -FailMarker "===GP0067_RESULT:WS01_PRE:FAIL:\d+==="
    if ($LASTEXITCODE -ne 0) { throw "WS-01 PRE probe failed" }

    # 4. VER-01 prep auto-run verifier
    Write-Host "=== [4/8] VER-01 PREP (auto-run + health check) ===" -ForegroundColor Yellow
    & $runCmd -VmName "VER-01" -Username $Username -SecurePassword $securePw -LogPath $logs["VER-01"] `
        -LoginFirst -BootWaitSeconds 1 -PostBootGraceSeconds 1 -MaxHandshakeAttempts 10 -TimeoutSeconds 180 -SendSudoPassword `
        -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_proto && (mountpoint -q /mnt/gp0067_proto || mount -o ro /dev/sr0 /mnt/gp0067_proto) && cp /mnt/gp0067_proto/deploy/m07_run_ver01.sh /tmp/m07_run_ver01.sh && bash /tmp/m07_run_ver01.sh prep'" `
        -PassMarker "===GP0067_RESULT:VER01_PREP:PASS===" -FailMarker "===GP0067_RESULT:VER01_PREP:FAIL:\d+==="
    if ($LASTEXITCODE -ne 0) { throw "VER-01 prep failed" }

    # 5. Execute rejected (403, 0 rows) + ONE authorized A2_block_flow (201) on GW-01
    Write-Host "=== [5/8] GW-01 EXEC (EV-08.2 reject + ONE authorized A2_block_flow) ===" -ForegroundColor Yellow
    & $runCmd -VmName "GW-01" -Username $Username -SecurePassword $securePw -LogPath $logs["GW-01"] `
        -TimeoutSeconds 120 -SendSudoPassword `
        -Command "sudo -k -S sh -c 'cp /mnt/gp0067_proto/deploy/m07_run_gw01_exec.sh /tmp/m07_run_gw01_exec.sh && bash /tmp/m07_run_gw01_exec.sh'" `
        -PassMarker "===GP0067_RESULT:GW01_EXEC:PASS===" -FailMarker "===GP0067_RESULT:GW01_EXEC:FAIL:\d+==="
    if ($LASTEXITCODE -ne 0) { throw "GW-01 execute failed" }

    # 6. POST probe from WS-01 (expect timeout/blocked!)
    Write-Host "=== [6/8] WS-01 POST probe to APP-01:8080 (expect blocked/timeout) ===" -ForegroundColor Yellow
    & $runCmd -VmName "WS-01" -Username $Username -SecurePassword $securePw -LogPath $logs["WS-01"] `
        -TimeoutSeconds 60 -SendSudoPassword `
        -Command "sudo -k -S bash /tmp/m07_run_ws01.sh post" `
        -PassMarker "===GP0067_RESULT:WS01_POST:PASS===" -FailMarker "===GP0067_RESULT:WS01_POST:FAIL:\d+==="
    if ($LASTEXITCODE -ne 0) { throw "WS-01 POST probe failed" }

    # 7. GW-01 postcheck (verify nftables drop counter >= 1 & SQLite ledger counts)
    Write-Host "=== [7/8] GW-01 POSTCHECK (nft drop counter + SQLite ledger + key wipe) ===" -ForegroundColor Yellow
    & $runCmd -VmName "GW-01" -Username $Username -SecurePassword $securePw -LogPath $logs["GW-01"] `
        -TimeoutSeconds 60 -SendSudoPassword `
        -Command "sudo -k -S sh -c 'cp /mnt/gp0067_proto/deploy/m07_run_gw01_post.sh /tmp/m07_run_gw01_post.sh && bash /tmp/m07_run_gw01_post.sh'" `
        -PassMarker "===GP0067_RESULT:GW01_POST:PASS===" -FailMarker "===GP0067_RESULT:GW01_POST:FAIL:\d+==="
    if ($LASTEXITCODE -ne 0) { throw "GW-01 postcheck failed" }

    $gwJson = Extract-JsonBetweenMarkers -Path $logs["GW-01"] -StartMarker "===M07_GW_JSON_START===" -EndMarker "===M07_GW_JSON_END==="
    $execId = if ($gwJson -and $gwJson.allow_branch.execution_id) { $gwJson.allow_branch.execution_id } else { "exec-m07-discovered" }

    # 8. VER-01 independent verification (10s sustained window + signed cycles & final result)
    Write-Host "=== [8/8] VER-01 VERIFY (independent cycles + 10s sustained verdict) ===" -ForegroundColor Yellow
    & $runCmd -VmName "VER-01" -Username $Username -SecurePassword $securePw -LogPath $logs["VER-01"] `
        -TimeoutSeconds 120 -SendSudoPassword `
        -Command "sudo -k -S bash /tmp/m07_run_ver01.sh verify $execId" `
        -PassMarker "===GP0067_RESULT:VER01_VERIFY:PASS===" -FailMarker "===GP0067_RESULT:VER01_VERIFY:FAIL:\d+==="
    if ($LASTEXITCODE -ne 0) { throw "VER-01 verify failed" }

    $verJson = Extract-JsonBetweenMarkers -Path $logs["VER-01"] -StartMarker "===M07_VER_JSON_START===" -EndMarker "===M07_VER_JSON_END==="
    $finishedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $isoHash = (Get-FileHash -Path $IsoPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $isoBytes = (Get-Item $IsoPath).Length

    $manifest = [ordered]@{
        schema_version = "1.0"
        run_classification = "local_laptop_f2_prototype_not_formal_d09"
        host = "MAHMOUDAHMED"
        ram_slice_mb = 4096
        vms_used = $vms
        started_at_utc = $startedUtc
        finished_at_utc = $finishedUtc
        iso_bytes = $isoBytes
        iso_sha256 = $isoHash
        ws01_pre_probe_http_200 = $true
        ws01_post_probe_blocked = $true
        gw01_evidence = $gwJson
        ver01_evidence = $verJson
    }
    $manifestDir = Split-Path -Parent $ManifestOut
    if (-not (Test-Path $manifestDir)) { New-Item -ItemType Directory -Path $manifestDir -Force | Out-Null }
    $manifest | ConvertTo-Json -Depth 12 | Set-Content -Path $ManifestOut -Encoding UTF8
    $allPassed = $true
} finally {
    foreach ($vm in @("WS-01", "VER-01", "APP-01", "GW-01")) {
        Stop-VmCleanly -VmName $vm -Pw $securePw
    }
    foreach ($vm in $vms) {
        if (-not (Test-VmRunning -VmName $vm)) {
            & $vbox modifyvm $vm --uart1 off | Out-Null
            & $vbox storageattach $vm --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium none | Out-Null
        }
    }
    # Restore pristine post-M06 snapshots on GW-01 and VER-01 so demo drop-ins never pollute clean state
    if (-not (Test-VmRunning -VmName "GW-01")) {
        Write-Host "[GW-01] Restoring clean snapshot gw01-c08-ready..." -ForegroundColor Cyan
        & $vbox snapshot "GW-01" restore "gw01-c08-ready" | Out-Null
    }
    if (-not (Test-VmRunning -VmName "VER-01")) {
        Write-Host "[VER-01] Restoring clean snapshot ver01-c09-ready..." -ForegroundColor Cyan
        & $vbox snapshot "VER-01" restore "ver01-c09-ready" | Out-Null
    }
}

if (-not $allPassed) { throw "M07 run did not complete cleanly." }
Write-Host ""
Write-Host "=== M07 LOCAL PROTOTYPE RUN COMPLETE (ALL 8 PHASES PASS) ===" -ForegroundColor Green
Write-Host "Manifest : $ManifestOut"
