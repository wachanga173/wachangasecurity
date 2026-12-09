# WACHANGA Windows downloader/launcher.
# Picks the correct self-update package for this machine, downloads it from a
# GitHub release, verifies SHA-256 against SHA256SUMS, extracts it, and runs it.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Version v0.3.17
#   .\install.ps1 -Version v0.3.17 -InstallDir "$env:USERPROFILE\wachanga" -Run

[CmdletBinding()]
param(
  [string]$Version = "v0.3.17",
  [string]$Repo = "wachanga173/wachangasecurity",
  [string]$InstallDir = "$env:USERPROFILE\wachanga",
  [switch]$Run
)

$ErrorActionPreference = "Stop"

function Get-GoArch {
  if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { return "arm64" }
  return "amd64"  # x64; Win11 ARM can emulate this too if needed
}

$ver = $Version.TrimStart('v')
$arch = Get-GoArch
$asset = "wachanga-$ver-windows-$arch.zip"
$base = "https://github.com/$Repo/releases/download/$Version"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$zip = Join-Path $InstallDir $asset
$sums = Join-Path $InstallDir "SHA256SUMS"

Write-Host "Detected Go arch: $arch"
Write-Host "Downloading $asset from $base ..."
Invoke-WebRequest -Uri "$base/$asset" -OutFile $zip
Invoke-WebRequest -Uri "$base/SHA256SUMS" -OutFile $sums

$expected = (Select-String -Path $sums -Pattern ([regex]::Escape($asset))).Line.Split(' ', 2)[0]
if (-not $expected) { throw "SHA256SUMS does not contain $asset" }
$actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected.ToLowerInvariant()) { throw "SHA-256 mismatch for ${asset}: expected $expected got $actual" }
Write-Host "SHA-256 OK: $actual"

$pkgDir = Join-Path $InstallDir "wachanga-$ver-windows-$arch"
Expand-Archive -Path $zip -DestinationPath $InstallDir -Force
$exe = Join-Path $pkgDir "wachanga.exe"
if (-not (Test-Path $exe)) { throw "zip did not contain $pkgDir/wachanga.exe" }
Unblock-File $exe -ErrorAction SilentlyContinue
Write-Host "Installed: $exe"
Write-Host "Run with: & `"$exe`" -addr 127.0.0.1:8787"

if ($Run) {
  & $exe -addr 127.0.0.1:8787
}
