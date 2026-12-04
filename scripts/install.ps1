param(
    [string]$Version = "v0.3.0",
    [string]$InstallDir = "$env:LOCALAPPDATA\GenOS\bin"
)

$ErrorActionPreference = "Stop"
$Repo = "genaropass/Gen-OS"
$Url = "https://github.com/$Repo/releases/download/$Version/genos-$Version-x86_64-pc-windows-msvc.zip"
$TmpZip = Join-Path $env:TEMP "genos-$Version.zip"

Write-Host "Downloading GenOS $Version for Windows x86_64..."
Invoke-WebRequest -Uri $Url -OutFile $TmpZip

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Expand-Archive -Path $TmpZip -DestinationPath $InstallDir -Force
Remove-Item -Force $TmpZip

Write-Host "Installed genos-guard.exe and genos-sentinel.exe to $InstallDir"
Write-Host "Run: & '$InstallDir\genos-sentinel.exe' redteam"
