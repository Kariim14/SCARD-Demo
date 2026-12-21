<#
.SYNOPSIS
    Build gp0067_ctrl01_bundle.iso (repo + PG 17.12 Linux + offline cp314 wheels)
    and rebuild gp0067_prototype.iso (for GW-01, VER-01, APP-01, WS-01).
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "D:\college\7th Term\Project I\gp0067_prototype",
    [string]$OfflineDir = "D:\GP0067_Lab\Downloads\ctrl01_offline",
    [string]$OutputIso = "D:\GP0067_Lab\ISOs\gp0067_ctrl01_bundle.iso",
    [string]$ProtoIso = "D:\GP0067_Lab\ISOs\gp0067_prototype.iso"
)

$ErrorActionPreference = "Stop"

# 1. Rebuild gp0067_prototype.iso so GW-01 / VER-01 / APP-01 / WS-01 get live5vm_* scripts
& (Join-Path $RepoRoot "deploy\build_prototype_iso.ps1") -RepoRoot $RepoRoot -OutputIso $ProtoIso

# 2. Validate offline Linux assets
$pgTar = Join-Path $OfflineDir "pg17_linux_amd64.tar.gz"
$whlDir = Join-Path $OfflineDir "wheels"
if (-not (Test-Path $pgTar)) { throw "Missing $pgTar" }
if (-not (Test-Path $whlDir)) { throw "Missing $whlDir" }

# 3. Stage CTRL-01 bundle ISO
$stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("gp0067_ctrl_stage_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

try {
    foreach ($rel in @("contracts", "governor", "gateway", "verifier", "scard_cs", "config", "tests", "scripts", "deploy")) {
        $src = Join-Path $RepoRoot $rel
        $dst = Join-Path $stageDir $rel
        Copy-Item -Path $src -Destination $dst -Recurse -Force
        Get-ChildItem -Path $dst -Recurse -Force | Where-Object {
            $_.Name -eq "__pycache__" -or $_.Extension -eq ".pyc" -or $_.Extension -eq ".db" -or $_.Extension -eq ".pem"
        } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
    Copy-Item -Path (Join-Path $RepoRoot "pyproject.toml") -Destination (Join-Path $stageDir "pyproject.toml") -Force
    Copy-Item -Path $pgTar -Destination (Join-Path $stageDir "pg17_linux_amd64.tar.gz") -Force
    Copy-Item -Path $whlDir -Destination (Join-Path $stageDir "wheels") -Recurse -Force

    # Normalize LF line endings on all .sh files
    Get-ChildItem -Path $stageDir -Recurse -Filter "*.sh" | ForEach-Object {
        $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
        $text = [System.Text.Encoding]::UTF8.GetString($bytes).Replace("`r`n", "`n")
        [System.IO.File]::WriteAllText($_.FullName, $text, (New-Object System.Text.UTF8Encoding($false)))
    }

    $outParent = Split-Path -Parent $OutputIso
    if (-not (Test-Path $outParent)) { New-Item -ItemType Directory -Path $outParent -Force | Out-Null }
    if (Test-Path $OutputIso) { Remove-Item -Path $OutputIso -Force }

    $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    $fsi.FileSystemsToCreate = 3 # ISO9660 + Joliet
    $fsi.VolumeName = "GP0067_CTRL01"
    $fsi.Root.AddTree($stageDir, $false)

    $result = $fsi.CreateResultImage()
    $stream = $result.ImageStream

    if (-not ("IsoStreamWriter" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

public static class IsoStreamWriter {
    public static void Save(object comStream, string outputPath) {
        IStream stream = (IStream)comStream;
        byte[] buffer = new byte[65536];
        IntPtr pcbRead = Marshal.AllocHGlobal(sizeof(int));
        try {
            using (FileStream fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None)) {
                while (true) {
                    stream.Read(buffer, buffer.Length, pcbRead);
                    int read = Marshal.ReadInt32(pcbRead);
                    if (read <= 0) break;
                    fs.Write(buffer, 0, read);
                }
            }
        } finally {
            Marshal.FreeHGlobal(pcbRead);
        }
    }
}
"@
    }

    [IsoStreamWriter]::Save($stream, $OutputIso)
    $fi = Get-Item $OutputIso
    $hash = (Get-FileHash -Path $OutputIso -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Output "CTRL_ISO_PATH=$OutputIso"
    Write-Output "CTRL_ISO_MB=$([math]::Round($fi.Length / 1MB, 2))"
    Write-Output "CTRL_ISO_SHA256=$hash"
} finally {
    if (Test-Path $stageDir) { Remove-Item -Path $stageDir -Recurse -Force -ErrorAction SilentlyContinue }
}
