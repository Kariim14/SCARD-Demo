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
    [int]$BootWaitSeconds = 30,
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
        Write-Host "[$VmName] Waiting ${BootWaitSeconds}s for boot before login handshake..." -ForegroundColor Cyan
        Start-Sleep -Seconds $BootWaitSeconds

        $ready = $false
        $readyToken = "GP0067_READY_" + ([guid]::NewGuid().ToString("N").Substring(0, 8))
        for ($attempt = 1; $attempt -le 4; $attempt++) {
            Write-Host "[$VmName] Login handshake attempt $attempt/4..." -ForegroundColor Cyan
            Send-VmEnter -Name $VmName
            Start-Sleep -Milliseconds 600
            Send-VmLine -Name $VmName -Text $Username -DelayMs 1000
            Send-VmLine -Name $VmName -Text $plainPw -DelayMs 2200
            Send-VmLine -Name $VmName -Text "sudo -S sh -c 'echo $readyToken > /dev/ttyS0'" -DelayMs 1000
            Send-VmLine -Name $VmName -Text $plainPw -DelayMs 800

            $deadline = (Get-Date).AddSeconds(12)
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
            throw "[$VmName] Failed to verify login/sudo handshake via serial log '$LogPath'."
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
