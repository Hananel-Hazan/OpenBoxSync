#Requires -Version 5.1
<#
.SYNOPSIS
    Builds and smoke-tests the portable Windows x86_64 distribution archive:
    `dist/OpenBoxSync-windows-x86_64.zip` and `dist/OpenBoxSync-windows-x86_64.zip.sha256`.

.DESCRIPTION
    Packages `openboxsync.exe`, `openboxsync-ui.exe`, `README-WINDOWS.txt`, and `LICENSE`
    into a clean portable directory (`OpenBoxSync-windows-x86_64/`) ready for either standard
    (`%LOCALAPPDATA%\OpenBoxSync`) or portable (`openboxsync.exe.home\`) operation.
    Cleans all temporary staging directories automatically in a `finally` block.
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$SkipSmokeTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if ($PSVersionTable.PSVersion.Major -ge 7) {
    $PSNativeCommandUseErrorActionPreference = $true
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $RepoRoot
try {
    if (-not $SkipBuild) {
        Write-Host "==> Building Windows release binaries (openboxsync.exe + openboxsync-ui.exe)..."
        & cargo build --release -p openboxsync-daemon -p openboxsync-ui
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release -p openboxsync-daemon -p openboxsync-ui failed with exit code $LASTEXITCODE"
        }
    }

    $DaemonExe = Join-Path $RepoRoot "target\release\openboxsync.exe"
    $UiExe     = Join-Path $RepoRoot "target\release\openboxsync-ui.exe"
    $License   = Join-Path $RepoRoot "LICENSE"
    if (-not (Test-Path $DaemonExe)) { throw "Missing daemon binary: $DaemonExe" }
    if (-not (Test-Path $UiExe))     { throw "Missing UI binary: $UiExe" }
    if (-not (Test-Path $License))   { throw "Missing LICENSE file: $License" }

    $DistDir = Join-Path $RepoRoot "dist"
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

    $ArchiveName = "OpenBoxSync-windows-x86_64.zip"
    $ArchivePath = Join-Path $DistDir $ArchiveName
    $ShaPath     = Join-Path $DistDir ($ArchiveName + ".sha256")

    $StageBase = Join-Path ([System.IO.Path]::GetTempPath()) ("openboxsync-win-pkg-" + [guid]::NewGuid().ToString("N"))
    $PkgRoot   = Join-Path $StageBase "OpenBoxSync-windows-x86_64"
    New-Item -ItemType Directory -Force -Path $PkgRoot | Out-Null

    try {
        Copy-Item -Path $DaemonExe -Destination (Join-Path $PkgRoot "openboxsync.exe") -Force
        Copy-Item -Path $UiExe     -Destination (Join-Path $PkgRoot "openboxsync-ui.exe") -Force
        Copy-Item -Path $License   -Destination (Join-Path $PkgRoot "LICENSE") -Force

        $ReadmeText = @"
OpenBoxSync for Windows (x86_64)
================================

Unofficial - not affiliated with, endorsed by, or sponsored by Box, Inc.
"Box" is a trademark of Box, Inc.
Provided "AS IS" without warranty of any kind under AGPL-3.0-or-later (see LICENSE).

Quick Start (Standard Mode)
---------------------------
1. Extract this folder anywhere you like (for example, C:\Users\<you>\Apps\OpenBoxSync\).
2. Double-click `openboxsync.exe` (or run `.\openboxsync.exe` in PowerShell).
   State, auth tokens (DPAPI-protected), SQLite DB, and logs live in:
   %LOCALAPPDATA%\OpenBoxSync\

Portable Mode (Zero AppData Footprint)
--------------------------------------
Create an empty folder named `openboxsync.exe.home` next to `openboxsync.exe` before launching.
All config, auth tokens, SQLite DB, hydration cache, and logs stay strictly inside
`openboxsync.exe.home\`.

Windows SmartScreen Notice
--------------------------
OpenBoxSync is an independent open-source project and is currently distributed as an
unsigned binary. On first run, Windows SmartScreen may show "Windows protected your PC".
Always verify the SHA-256 checksum against `SHA256SUMS.txt` from the official GitHub Release:
  Get-FileHash .\OpenBoxSync-windows-x86_64.zip -Algorithm SHA256
Then click "More info" -> "Run anyway" (or unblock via `Unblock-File`).

Online-Only Cloud Files & Explorer Integration
----------------------------------------------
- On Windows 10 (1709+) and Windows 11 on NTFS, Online-Only sync roots and subfolder
  carve-outs use Microsoft's built-in Cloud Files API (CfApi / cldapi.dll) with native
  File Explorer cloud status badges - no third-party kernel drivers or admin install needed.
- Enable the optional per-user 6-item File Explorer right-click menu:
    .\openboxsync.exe badges install

Clean Uninstall (Zero Leftovers)
--------------------------------
1. Stop the daemon:
     .\openboxsync.exe quit
2. Remove the optional Explorer menu and unregister all Online-Only cloud sync roots:
     .\openboxsync.exe badges uninstall --unregister-cloud-roots
3. Remove startup autostart if enabled (Settings -> Launch at Login, or delete the
   `OpenBoxSync` value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`).
4. Delete this folder (and `%LOCALAPPDATA%\OpenBoxSync\` if using Standard Mode).
   Your synced Box folders and files are never deleted.
"@
        [System.IO.File]::WriteAllText((Join-Path $PkgRoot "README-WINDOWS.txt"), $ReadmeText, [System.Text.UTF8Encoding]::new($false))

        if (Test-Path $ArchivePath) { Remove-Item -Force $ArchivePath }

        Add-Type -AssemblyName System.IO.Compression
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::Open($ArchivePath, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            Get-ChildItem -Path $PkgRoot -File | Sort-Object Name | ForEach-Object {
                $entryName = "OpenBoxSync-windows-x86_64/" + $_.Name
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                    $zip,
                    $_.FullName,
                    $entryName,
                    [System.IO.Compression.CompressionLevel]::Optimal
                ) | Out-Null
            }
        } finally {
            $zip.Dispose()
        }

        $HashHex = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        $ShaLine = "$HashHex  $ArchiveName`n"
        [System.IO.File]::WriteAllText($ShaPath, $ShaLine, [System.Text.UTF8Encoding]::new($false))

        Write-Host "==> Created $ArchivePath ($HashHex)"

        if (-not $SkipSmokeTest) {
            Write-Host "==> Running isolated extracted-zip portable & standard smoke checks..."
            $ExtractDir = Join-Path $StageBase "extracted"
            [System.IO.Compression.ZipFile]::ExtractToDirectory($ArchivePath, $ExtractDir)

            $ExtractedPkg = Join-Path $ExtractDir "OpenBoxSync-windows-x86_64"
            $ExtDaemon    = Join-Path $ExtractedPkg "openboxsync.exe"
            $ExtUi        = Join-Path $ExtractedPkg "openboxsync-ui.exe"
            if (-not (Test-Path $ExtDaemon)) { throw "Extracted zip missing openboxsync.exe" }
            if (-not (Test-Path $ExtUi))     { throw "Extracted zip missing openboxsync-ui.exe" }
            if (-not (Test-Path (Join-Path $ExtractedPkg "README-WINDOWS.txt"))) { throw "Extracted zip missing README-WINDOWS.txt" }
            if (-not (Test-Path (Join-Path $ExtractedPkg "LICENSE"))) { throw "Extracted zip missing LICENSE" }

            # Verify portable `openboxsync.exe.home` auto-detection without touching %LOCALAPPDATA%
            $PortableHome = Join-Path $ExtractedPkg "openboxsync.exe.home"
            New-Item -ItemType Directory -Force -Path $PortableHome | Out-Null
            $FakeRealHome = Join-Path $StageBase "fake-real-home"
            New-Item -ItemType Directory -Force -Path $FakeRealHome | Out-Null

            & $ExtDaemon --version
            & $ExtDaemon --headless health-check
            & $ExtDaemon --headless cache status
            & $ExtDaemon --headless badges install --no-refresh-caches --real-home-override $FakeRealHome
            & $ExtDaemon --headless badges status --real-home-override $FakeRealHome
            & $ExtDaemon --headless badges uninstall --no-refresh-caches --unregister-cloud-roots --real-home-override $FakeRealHome
            & $ExtUi --home $PortableHome --smoke-check

            if (-not (Test-Path (Join-Path $PortableHome "state.sqlite"))) {
                throw "Portable mode did not create state.sqlite inside $PortableHome"
            }
            $Leftovers = @(Get-ChildItem -Force -Path $FakeRealHome)
            if ($Leftovers.Count -ne 0) {
                throw "Expected zero leftovers in isolated fake real home after badges uninstall, found: $($Leftovers.Name -join ', ')"
            }
            Write-Host "==> Extracted Windows zip smoke checks PASSED."
        }
    } finally {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $StageBase
    }
} finally {
    Pop-Location
}
