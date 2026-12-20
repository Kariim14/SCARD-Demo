<#
.SYNOPSIS
    M06 host capacity and NFR-01 VirtualBox NIC isolation audit for MAHMOUDAHMED.
#>
[CmdletBinding()]
param(
    [string]$ReportPath = "D:\GP0067_Lab\Reports\M06_host_capacity_report.txt"
)

$ErrorActionPreference = "Stop"
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
if (-not (Test-Path $vbox)) { throw "VBoxManage.exe not found at $vbox" }

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("GP-0067 M06 Host Capacity & NFR-01 NIC Audit")
$lines.Add("Timestamp: $(Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK')")
$lines.Add("Host: $env:COMPUTERNAME")
$lines.Add("")

$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$totalRamGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
$freeRamGB = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
$driveD = Get-PSDrive D
$freeDGB = [math]::Round($driveD.Free / 1GB, 2)
$usedDGB = [math]::Round($driveD.Used / 1GB, 2)

$lines.Add("=== Host Resources ===")
$lines.Add("CPU: $($cpu.Name) ($($cpu.NumberOfCores) cores / $($cpu.NumberOfLogicalProcessors) threads)")
$lines.Add("RAM: $totalRamGB GB total | $freeRamGB GB free")
$lines.Add("Disk D: $freeDGB GB free | $usedDGB GB used")
$lines.Add("")

$lines.Add("=== Running VMs ===")
$running = & $vbox list runningvms
if ($running) {
    foreach ($r in $running) { $lines.Add("  $r") }
} else {
    $lines.Add("  (none)")
}
$lines.Add("")

$lines.Add("=== GP-0067 Lab VMs & NIC Audit (NFR-01) ===")
$gpNames = @("GP0067-BASE", "GW-01", "WS-01", "VER-01", "BENIGN-01", "APP-01", "DB-01", "DEC-01", "CTRL-01", "ATT-01")
$violations = 0
$otherVms = New-Object System.Collections.Generic.List[string]
$vmList = & $vbox list vms
foreach ($entry in $vmList) {
    if ($entry -match '^"([^"]+)"\s+\{([^}]+)\}$') {
        $name = $Matches[1]
        $uuid = $Matches[2]
        if ($name -eq "<inaccessible>") {
            $otherVms.Add("  <inaccessible> ({$uuid}) | SKIPPED (stale/unregistered entry)")
            continue
        }
        $info = & $vbox showvminfo $name --machinereadable
        if ($LASTEXITCODE -ne 0) {
            $otherVms.Add("  $name ({$uuid}) | ERROR reading showvminfo")
            continue
        }
        $memLine = ($info | Where-Object { $_ -like 'memory=*' } | Select-Object -First 1)
        $mem = if ($memLine) { [string]($memLine -replace '^memory=', '') } else { 'unknown' }
        $nics = @()
        $vmViolations = 0
        for ($i = 1; $i -le 8; $i++) {
            $rawNic = ($info | Where-Object { $_ -like "nic$i=*" } | Select-Object -First 1)
            $nicVal = if ($rawNic) { ([string]($rawNic -replace "^nic$i=", '')).Trim('"') } else { '' }
            if ($nicVal -and $nicVal -ne 'none') {
                $nics += "nic$i=$nicVal"
                if ($nicVal -ne 'intnet') {
                    $vmViolations++
                }
            }
        }
        $nicSummary = if ($nics.Count -gt 0) { $nics -join ', ' } else { 'none' }
        if ($gpNames -contains $name) {
            if ($vmViolations -gt 0) {
                $violations += $vmViolations
                $lines.Add("  [VIOLATION] $name ({$uuid}) | RAM=${mem}MB | NICs: $nicSummary (expected intnet only!)")
            } else {
                $lines.Add("  [OK] $name ({$uuid}) | RAM=${mem}MB | NICs: $nicSummary")
            }
        } else {
            $otherVms.Add("  $name ({$uuid}) | RAM=${mem}MB | NICs: $nicSummary (non-GP0067, informational)")
        }
    }
}

$lines.Add("")
$lines.Add("=== Other Host VMs (Non-GP0067, Informational Only) ===")
foreach ($o in $otherVms) { $lines.Add($o) }

$lines.Add("")
$lines.Add("Total GP-0067 NFR-01 NAT/Bridged/HostOnly violations: $violations")

$parentDir = Split-Path -Parent $ReportPath
if (-not (Test-Path $parentDir)) { New-Item -ItemType Directory -Path $parentDir -Force | Out-Null }
$lines | Set-Content -Path $ReportPath -Encoding UTF8
$lines | ForEach-Object { Write-Output $_ }

if ($violations -ne 0) {
    throw "GP-0067 NFR-01 isolation audit FAILED with $violations violation(s)!"
}
