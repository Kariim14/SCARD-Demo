<#
.SYNOPSIS
    Zero-typing NFR-01-safe command runner for isolated VirtualBox VMs via keyboardputstring + serial log.
.DESCRIPTION
    Sends keystrokes to a running VirtualBox guest without adding any NAT/Host-Only NICs.
    Prompts for password ONCE via Read-Host -AsSecureString if not passed; never logs or prints it.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$VmName,
    [Parameter(Mandatory = $true)][string]$Command,
    [string]$Username = "gp0067",
    [SecureString]$SecurePassword,
    [Parameter(Mandatory = $true)][string]$LogPath,
    [int]$TimeoutSeconds = 240,
    [switch]$LoginFirst,
    [int]$BootWaitSeconds = 180,
    [int]$PostBootGraceSeconds = 20,
    [int]$MaxHandshakeAttempts = 10,
    [string]$PassMarker,
    [string]$FailMarker,
    [switch]$SendSudoPassword
)

$ErrorActionPreference = "Stop"
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
if (-not (Test-Path $vbox)) { throw "VBoxManage.exe not found at $vbox" }

function Send-VmEnter {
    param([string]$Name)
    & $vbox controlvm $Name keyboardputscancode 1c 9c | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to send Enter to '$Name'" }
}

function Send-VmLine {
    param([string]$Name, [string]$Text, [int]$DelayMs = 300)
    if ($Text.Length -gt 0) {
        & $vbox controlvm $Name keyboardputstring $Text | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to send keystrokes to '$Name'" }
    }
    Start-Sleep -Milliseconds 120
    Send-VmEnter -Name $Name
    if ($DelayMs -gt 0) { Start-Sleep -Milliseconds $DelayMs }
}

function Send-VmClearPrompt {
    param([string]$Name, [switch]$IncludeLogout)
    # Ctrl+C (1d 2e ae 9d), Ctrl+U (1d 16 96 9d), optional Ctrl+D (1d 20 a0 9d), Enter (1c 9c)
    & $vbox controlvm $Name keyboardputscancode 1d 2e ae 9d | Out-Null
    Start-Sleep -Milliseconds 200
    & $vbox controlvm $Name keyboardputscancode 1d 16 96 9d | Out-Null
    Start-Sleep -Milliseconds 200
    if ($IncludeLogout) {
        & $vbox controlvm $Name keyboardputscancode 1d 20 a0 9d | Out-Null
        Start-Sleep -Milliseconds 1500
    }
    Send-VmEnter -Name $Name
    Start-Sleep -Milliseconds 500
}

function Get-VmLogPath {
    param([string]$Name)
    $info = & $vbox showvminfo $Name --machinereadable
    foreach ($line in $info) {
        if ($line -match '^LogFldr="(.*)"$') {
            $folder = $matches[1].Replace('\\', '\')
            return (Join-Path $folder "VBox.log")
        }
    }
    return $null
}

function Save-VmDiagScreenshot {
    param([string]$Name, [string]$OutPath)
    try {
        & $vbox controlvm $Name screenshotpng $OutPath | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[$Name] Saved diagnostic screenshot: $OutPath" -ForegroundColor Yellow
        }
    } catch {
        Write-Warning "[$Name] Could not save diagnostic screenshot: $_"
    }
}

function Read-LogSafe {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return "" }
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
            return $sr.ReadToEnd()
        } finally {
            $sr.Close()
            $fs.Close()
        }
    } catch {
        return ""
    }
}

$bstr = [IntPtr]::Zero
$plainPw = $null

try {
    if ($LoginFirst -or $SendSudoPassword) {
        if (-not $SecurePassword) {
            $SecurePassword = Read-Host "Enter password for VM user '$Username' (hidden, memory only)" -AsSecureString
        }
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecurePassword)
        $plainPw = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    }

    if ($LoginFirst) {
        $diagDir = Split-Path -Parent $LogPath
        $vboxLog = Get-VmLogPath -Name $VmName
        $pollStart = Get-Date
        $guestUp = $false

        Write-Host "[$VmName] Waiting for guest boot via VBox.log (up to ${BootWaitSeconds}s)..." -ForegroundColor Cyan
        Start-Sleep -Seconds 3
        $bootDeadline = $pollStart.AddSeconds($BootWaitSeconds)
        while ((Get-Date) -lt $bootDeadline) {
            if ($vboxLog -and (Test-Path $vboxLog)) {
                $item = Get-Item $vboxLog
                if ($item.LastWriteTime -ge $pollStart.AddSeconds(-15)) {
                    $vContent = Read-LogSafe -Path $vboxLog
                    if ($vContent -match "vboxguest: host-version") {
                        $guestUp = $true
                        $bootSecs = [math]::Round(((Get-Date) - $pollStart).TotalSeconds, 1)
                        Write-Host "[$VmName] Guest kernel/vboxguest ready in ${bootSecs}s. Waiting ${PostBootGraceSeconds}s for getty..." -ForegroundColor Green
                        break
                    }
                }
            }
            Start-Sleep -Seconds 2
        }

        if ($guestUp) {
            Start-Sleep -Seconds $PostBootGraceSeconds
        } else {
            $timeoutPng = Join-Path $diagDir "${VmName}_boot_timeout.png"
            Save-VmDiagScreenshot -Name $VmName -OutPath $timeoutPng
            Write-Warning "[$VmName] 'vboxguest: host-version' not seen in VBox.log within ${BootWaitSeconds}s; attempting login handshake anyway."
        }

        $ready = $false
        $readyToken = "GP0067_READY_" + ([guid]::NewGuid().ToString("N").Substring(0, 8))
        for ($attempt = 1; $attempt -le $MaxHandshakeAttempts; $attempt++) {
            Write-Host "[$VmName] Login handshake attempt $attempt/$MaxHandshakeAttempts..." -ForegroundColor Cyan
            Send-VmClearPrompt -Name $VmName -IncludeLogout:($attempt -gt 1)
            Send-VmLine -Name $VmName -Text $Username -DelayMs 1800
            Send-VmLine -Name $VmName -Text $plainPw -DelayMs 4000
            Send-VmLine -Name $VmName -Text "sudo -k -S sh -c 'echo $readyToken > /dev/ttyS0'" -DelayMs 1800
            Send-VmLine -Name $VmName -Text $plainPw -DelayMs 1200

            $deadline = (Get-Date).AddSeconds(14)
            while ((Get-Date) -lt $deadline) {
                $content = Read-LogSafe -Path $LogPath
                if ($content -match [regex]::Escape($readyToken)) {
                    $ready = $true
                    break
                }
                Start-Sleep -Seconds 1
            }
            if ($ready) {
                Write-Host "[$VmName] Login + sudo handshake VERIFIED." -ForegroundColor Green
                break
            }
        }
        if (-not $ready) {
            $failPng = Join-Path $diagDir "${VmName}_handshake_fail.png"
            Save-VmDiagScreenshot -Name $VmName -OutPath $failPng
            throw "[$VmName] Failed to verify login/sudo handshake via serial log '$LogPath'. Diagnostic screenshot: '$failPng'."
        }
    }

    $beforeLen = (Read-LogSafe -Path $LogPath).Length
    Write-Host "[$VmName] Sending command..." -ForegroundColor Cyan
    Send-VmLine -Name $VmName -Text $Command -DelayMs 900
    if ($SendSudoPassword) {
        Send-VmLine -Name $VmName -Text $plainPw -DelayMs 400
    }

    if ($PassMarker -or $FailMarker) {
        $printedLen = $beforeLen
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ((Get-Date) -lt $deadline) {
            $full = Read-LogSafe -Path $LogPath
            if ($full.Length -gt $printedLen) {
                $delta = $full.Substring($printedLen)
                $printedLen = $full.Length
                Write-Host $delta -NoNewline
            }
            $window = if ($full.Length -gt $beforeLen) { $full.Substring($beforeLen) } else { "" }
            if ($PassMarker -and ($window -match $PassMarker)) {
                Write-Host ""
                Write-Host "[$VmName] PASS marker matched: $PassMarker" -ForegroundColor Green
                exit 0
            }
            if ($FailMarker -and ($window -match $FailMarker)) {
                Write-Host ""
                throw "[$VmName] FAIL marker matched: $FailMarker"
            }
            Start-Sleep -Seconds 2
        }
        throw "[$VmName] Timed out after ${TimeoutSeconds}s waiting for marker in '$LogPath'."
    }
} finally {
    $plainPw = $null
    if ($bstr -ne [IntPtr]::Zero) {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}
