<#
.SYNOPSIS
    Boot and wire the Live 5-VM Isolated Lab (CTRL-01 + GW-01 + VER-01 + APP-01 + WS-01).
    Only CTRL-01 gets nic2=hostonly (10.10.90.50/24, zero gateway, ip_forward=0) for browser UI.
    All 4 other VMs stay 100% intnet-only (NFR-01). Zero NAT/Bridged on all 5 VMs.
#>
[CmdletBinding()]
param(
    [string]$ProtoIso = "D:\GP0067_Lab\ISOs\gp0067_prototype.iso",
    [string]$CtrlIso = "D:\GP0067_Lab\ISOs\gp0067_ctrl01_bundle.iso",
    [string]$ReportsDir = "D:\GP0067_Lab\Reports",
    [string]$Username = "gp0067",
    [SecureString]$SecurePassword,
    [string]$HostOnlyAdapter = "VirtualBox Host-Only Ethernet Adapter"
)

$ErrorActionPreference = "Stop"
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$runCmd = Join-Path $scriptDir "run_vm_cmd.ps1"

$ramMap = @{
    "CTRL-01" = 1536
    "GW-01"   = 1024
    "VER-01"  = 1024
    "APP-01"  = 1024
    "WS-01"   = 1024
}
$vms = @("GW-01", "VER-01", "APP-01", "WS-01", "CTRL-01")
$logs = @{}
foreach ($vm in $vms) {
    $logs[$vm] = Join-Path $ReportsDir ("live5vm_" + $vm.ToLower().Replace("-", "") + "_serial.log")
}

function Extract-JsonBetweenMarkers {
    param([string]$Path, [string]$StartMarker, [string]$EndMarker)
    $raw = Get-Content -Path $Path -Raw -Encoding UTF8
    $pattern = [regex]::Escape($StartMarker) + "\s*(\{.*?\})\s*" + [regex]::Escape($EndMarker)
    $matches = [regex]::Matches($raw, $pattern, [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if ($matches.Count -eq 0) { return $null }
    return $matches[$matches.Count - 1].Groups[1].Value
}

function ConvertTo-CompactB64 {
    param([string]$JsonText)
    $minified = ($JsonText | ConvertFrom-Json) | ConvertTo-Json -Compress -Depth 6
    return [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($minified))
}

if (-not (Test-Path $ProtoIso)) { throw "Missing $ProtoIso" }
if (-not (Test-Path $CtrlIso)) { throw "Missing $CtrlIso" }
if (-not (Test-Path $ReportsDir)) { New-Item -ItemType Directory -Path $ReportsDir -Force | Out-Null }

$running = & $vbox list runningvms
foreach ($vm in $vms) {
    if ($running | Select-String ('"' + [regex]::Escape($vm) + '"')) {
        throw "VM '$vm' is already running. Stop it first with deploy\stop_live_5vm_lab.ps1"
    }
}

$securePw = if ($SecurePassword) { $SecurePassword } else { Read-Host "Enter password for VM user '$Username'" -AsSecureString }

# 1. Configure hardware (RAM profile, 1 vCPU under HVCI/NEM, UART1 log, ISO, Host-Only ONLY on CTRL-01 nic2)
foreach ($vm in $vms) {
    $lp = $logs[$vm]
    if (Test-Path $lp) { Remove-Item -Path $lp -Force }
    $mem = $ramMap[$vm]
    $iso = if ($vm -eq "CTRL-01") { $CtrlIso } else { $ProtoIso }
    Write-Host "[$vm] Configuring RAM=${mem}MB, --cpus 1, UART1, read-only ISO..." -ForegroundColor Cyan
    & $vbox modifyvm $vm --memory $mem --cpus 1 --uart1 0x3F8 4 --uart-mode1 file $lp | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "modifyvm failed on $vm" }
    & $vbox storageattach $vm --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium $iso | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "storageattach failed on $vm" }
}
Write-Host "[CTRL-01] Attaching Host-Only nic2 ($HostOnlyAdapter, MAC 02:67:00:00:50:90, zero NAT/Bridged)..." -ForegroundColor Cyan
& $vbox modifyvm "CTRL-01" --nic2 hostonly --hostonlyadapter2 $HostOnlyAdapter --macaddress2 026700005090 --cableconnected2 on | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to attach Host-Only nic2 on CTRL-01" }

# 2. Boot all 5 VMs in parallel (staggered 5s + 145s boot wait under HVCI/NEM)
Write-Host "=== [BOOT] Starting 5 VMs (5.5 GB total RAM, 1 vCPU each) ===" -ForegroundColor Yellow
foreach ($vm in $vms) {
    Write-Host "[$vm] Starting headless..." -ForegroundColor Cyan
    & $vbox startvm $vm --type headless | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to start $vm" }
    Start-Sleep -Seconds 5
}
Write-Host "Waiting 145s for all 5 Ubuntu guests to reach login concurrently..." -ForegroundColor Cyan
Start-Sleep -Seconds 145

# 3. Prep GW-01 (nft baseline + extract GW-01 PUBLIC source key)
Write-Host "=== [1/7] GW-01 PREP ===" -ForegroundColor Yellow
& $runCmd -VmName "GW-01" -Username $Username -SecurePassword $securePw -LogPath $logs["GW-01"] `
    -LoginFirst -BootWaitSeconds 1 -PostBootGraceSeconds 1 -MaxHandshakeAttempts 12 -TimeoutSeconds 240 -SendSudoPassword `
    -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_proto && (mountpoint -q /mnt/gp0067_proto || mount -o ro /dev/sr0 /mnt/gp0067_proto) && cp /mnt/gp0067_proto/deploy/live5vm_run_gw01.sh /tmp/live5vm_run_gw01.sh && bash /tmp/live5vm_run_gw01.sh prep'" `
    -PassMarker "===GP0067_RESULT:GW01_LIVE_PREP:PASS===" -FailMarker "===GP0067_RESULT:GW01_LIVE_PREP:FAIL:\d+==="
if ($LASTEXITCODE -ne 0) { throw "GW-01 live prep failed" }
$gwPubJson = Extract-JsonBetweenMarkers -Path $logs["GW-01"] -StartMarker "===PUBKEY_GW01_START===" -EndMarker "===PUBKEY_GW01_END==="
if (-not $gwPubJson) { throw "Could not extract GW-01 public key JSON" }

# 4. Prep APP-01 (:8080 target + :8081 health; sshd :22 already running)
Write-Host "=== [2/7] APP-01 PREP ===" -ForegroundColor Yellow
& $runCmd -VmName "APP-01" -Username $Username -SecurePassword $securePw -LogPath $logs["APP-01"] `
    -LoginFirst -BootWaitSeconds 1 -PostBootGraceSeconds 1 -MaxHandshakeAttempts 12 -TimeoutSeconds 200 -SendSudoPassword `
    -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_proto && (mountpoint -q /mnt/gp0067_proto || mount -o ro /dev/sr0 /mnt/gp0067_proto) && cp /mnt/gp0067_proto/deploy/m07_run_app01.sh /tmp/m07_run_app01.sh && bash /tmp/m07_run_app01.sh'" `
    -PassMarker "===GP0067_RESULT:APP01:PASS===" -FailMarker "===GP0067_RESULT:APP01:FAIL:\d+==="
if ($LASTEXITCODE -ne 0) { throw "APP-01 prep failed" }

# 5. Prep WS-01 (live probe agent on :8090)
Write-Host "=== [3/7] WS-01 LIVE PROBE AGENT ===" -ForegroundColor Yellow
& $runCmd -VmName "WS-01" -Username $Username -SecurePassword $securePw -LogPath $logs["WS-01"] `
    -LoginFirst -BootWaitSeconds 1 -PostBootGraceSeconds 1 -MaxHandshakeAttempts 12 -TimeoutSeconds 200 -SendSudoPassword `
    -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_proto && (mountpoint -q /mnt/gp0067_proto || mount -o ro /dev/sr0 /mnt/gp0067_proto) && cp /mnt/gp0067_proto/deploy/live5vm_run_ws01.sh /tmp/live5vm_run_ws01.sh && bash /tmp/live5vm_run_ws01.sh'" `
    -PassMarker "===GP0067_RESULT:WS01_LIVE:PASS===" -FailMarker "===GP0067_RESULT:WS01_LIVE:FAIL:\d+==="
if ($LASTEXITCODE -ne 0) { throw "WS-01 live probe agent failed" }

# 6. Prep VER-01 (auto_run_jobs + business check :8081 + extract VER-01 PUBLIC key)
Write-Host "=== [4/7] VER-01 PREP ===" -ForegroundColor Yellow
& $runCmd -VmName "VER-01" -Username $Username -SecurePassword $securePw -LogPath $logs["VER-01"] `
    -LoginFirst -BootWaitSeconds 1 -PostBootGraceSeconds 1 -MaxHandshakeAttempts 12 -TimeoutSeconds 220 -SendSudoPassword `
    -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_proto && (mountpoint -q /mnt/gp0067_proto || mount -o ro /dev/sr0 /mnt/gp0067_proto) && cp /mnt/gp0067_proto/deploy/live5vm_run_ver01.sh /tmp/live5vm_run_ver01.sh && bash /tmp/live5vm_run_ver01.sh'" `
    -PassMarker "===GP0067_RESULT:VER01_LIVE_PREP:PASS===" -FailMarker "===GP0067_RESULT:VER01_LIVE_PREP:FAIL:\d+==="
if ($LASTEXITCODE -ne 0) { throw "VER-01 live prep failed" }
$verPubJson = Extract-JsonBetweenMarkers -Path $logs["VER-01"] -StartMarker "===PUBKEY_VER01_START===" -EndMarker "===PUBKEY_VER01_END==="
if (-not $verPubJson) { throw "Could not extract VER-01 public key JSON" }

# 7. Setup CTRL-01 (Host-Only 10.10.90.50, PG 17.12, venv, C07 keys -> extract PUBLIC trust bundle)
Write-Host "=== [5/7] CTRL-01 SETUP (PG 17.12 + offline venv + C07 keys + Host-Only 10.10.90.50) ===" -ForegroundColor Yellow
& $runCmd -VmName "CTRL-01" -Username $Username -SecurePassword $securePw -LogPath $logs["CTRL-01"] `
    -LoginFirst -BootWaitSeconds 1 -PostBootGraceSeconds 1 -MaxHandshakeAttempts 12 -TimeoutSeconds 360 -SendSudoPassword `
    -Command "sudo -k -S sh -c 'mkdir -p /mnt/gp0067_ctrl && (mountpoint -q /mnt/gp0067_ctrl || mount -o ro /dev/sr0 /mnt/gp0067_ctrl) && cp /mnt/gp0067_ctrl/deploy/install_on_ctrl01.sh /tmp/install_on_ctrl01.sh && bash /tmp/install_on_ctrl01.sh setup'" `
    -PassMarker "===GP0067_RESULT:CTRL01_SETUP:PASS===" -FailMarker "===GP0067_RESULT:CTRL01_SETUP:FAIL:\d+==="
if ($LASTEXITCODE -ne 0) { throw "CTRL-01 setup failed" }
$c07PubRaw = Extract-JsonBetweenMarkers -Path $logs["CTRL-01"] -StartMarker "===PUBKEY_C07_START===" -EndMarker "===PUBKEY_C07_END==="
if (-not $c07PubRaw) { throw "Could not extract C07 public trust bundle JSON" }

# Filter C07 trust bundle to the 2 keys GW-01 requires (execution_authorization + authorization_revocation)
$c07Obj = $c07PubRaw | ConvertFrom-Json
$gwTrustObj = [ordered]@{}
foreach ($prop in $c07Obj.PSObject.Properties) {
    if ($prop.Value.purpose -eq "execution_authorization" -or $prop.Value.purpose -eq "authorization_revocation") {
        $gwTrustObj[$prop.Name] = $prop.Value
    }
}
$gwTrustB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($gwTrustObj | ConvertTo-Json -Compress -Depth 5)))
$gwPubB64 = ConvertTo-CompactB64 $gwPubJson
$verPubB64 = ConvertTo-CompactB64 $verPubJson

# 8. Apply ONLY C07 PUBLIC keys to GW-01 and restart C08
Write-Host "=== [6/7] GW-01 APPLY C07 PUBLIC TRUST BUNDLE ===" -ForegroundColor Yellow
& $runCmd -VmName "GW-01" -Username $Username -SecurePassword $securePw -LogPath $logs["GW-01"] `
    -TimeoutSeconds 120 -SendSudoPassword `
    -Command "sudo -k -S bash /tmp/live5vm_run_gw01.sh apply_trust $gwTrustB64" `
    -PassMarker "===GP0067_RESULT:GW01_LIVE_TRUST:PASS===" -FailMarker "===GP0067_RESULT:GW01_LIVE_TRUST:FAIL:\d+==="
if ($LASTEXITCODE -ne 0) { throw "GW-01 trust apply failed" }

# 9. Provide ONLY GW-01 & VER-01 PUBLIC keys to CTRL-01 and start CS + PG 17.12 + Live 5-VM UI
Write-Host "=== [7/7] CTRL-01 START LIVE 5-VM UI (https://10.10.90.50:8440/) ===" -ForegroundColor Yellow
& $runCmd -VmName "CTRL-01" -Username $Username -SecurePassword $securePw -LogPath $logs["CTRL-01"] `
    -TimeoutSeconds 150 -SendSudoPassword `
    -Command "sudo -k -S bash /tmp/install_on_ctrl01.sh start $gwPubB64 $verPubB64" `
    -PassMarker "===GP0067_RESULT:CTRL01_START:PASS===" -FailMarker "===GP0067_RESULT:CTRL01_START:FAIL:\d+==="
if ($LASTEXITCODE -ne 0) { throw "CTRL-01 start failed" }

# Verify TCP 10.10.90.50:8440 reachable from Windows host
Start-Sleep -Seconds 2
$tcpOk = $false
try {
    $tc = New-Object System.Net.Sockets.TcpClient
    $ar = $tc.BeginConnect("10.10.90.50", 8440, $null, $null)
    if ($ar.AsyncWaitHandle.WaitOne(4000, $false) -and $tc.Connected) { $tcpOk = $true }
    $tc.Close()
} catch { }

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "GP-0067 LIVE 5-VM ISOLATED LAB IS UP!" -ForegroundColor Green
Write-Host "Open in browser : https://10.10.90.50:8440/" -ForegroundColor Green
Write-Host "Windows TCP 8440: $tcpOk" -ForegroundColor Green
Write-Host "Stop when done  : .\deploy\stop_live_5vm_lab.ps1 -RestoreSnapshots" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Green
if (-not $tcpOk) {
    Write-Warning "TCP 10.10.90.50:8440 did not respond immediately from Windows; verify Host-Only adapter 10.10.90.1."
}
