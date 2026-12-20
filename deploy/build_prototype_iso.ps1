<#
.SYNOPSIS
    Build read-only gp0067_prototype.iso using built-in Windows IMAPI2FS (zero external tools).
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "D:\college\7th Term\Project I\gp0067_prototype",
    [string]$OutputIso = "D:\GP0067_Lab\ISOs\gp0067_prototype.iso"
)

$ErrorActionPreference = "Stop"

$stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("gp0067_iso_stage_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

try {
    foreach ($rel in @("contracts", "gateway", "verifier", "governor", "config", "deploy")) {
        $src = Join-Path $RepoRoot $rel
        $dst = Join-Path $stageDir $rel
        if (-not (Test-Path $src)) { throw "Missing source folder: $src" }
        Copy-Item -Path $src -Destination $dst -Recurse -Force
        # Strip __pycache__, compiled bytecode, local DBs, and private key files
        Get-ChildItem -Path $dst -Recurse -Force | Where-Object {
            $_.Name -eq "__pycache__" -or $_.Extension -eq ".pyc" -or $_.Extension -eq ".db" -or $_.Extension -eq ".pem" -or $_.Extension -eq ".key"
        } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
    Copy-Item -Path (Join-Path $RepoRoot "pyproject.toml") -Destination (Join-Path $stageDir "pyproject.toml") -Force

    # Verify LF line endings on all .sh files in stageDir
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
    $fsi.VolumeName = "GP0067_PROTO"
    $fsi.Root.AddTree($stageDir, $false)

    $result = $fsi.CreateResultImage()
    $stream = $result.ImageStream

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

    [IsoStreamWriter]::Save($stream, $OutputIso)
    $fileInfo = Get-Item $OutputIso
    if ($fileInfo.Length -le 0) { throw "Generated ISO is empty!" }
    $hash = (Get-FileHash -Path $OutputIso -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Output "ISO_PATH=$OutputIso"
    Write-Output "ISO_BYTES=$($fileInfo.Length)"
    Write-Output "ISO_SHA256=$hash"
} finally {
    if (Test-Path $stageDir) { Remove-Item -Path $stageDir -Recurse -Force -ErrorAction SilentlyContinue }
}
