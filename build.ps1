# Builds dist\<Name>.exe (single-file Windows console app) with PyInstaller.
# Usage:  powershell -ExecutionPolicy Bypass -File build.ps1 [-Name loopayeh-webkit-autoloader]
param([string]$Name = "loopayeh-webkit-autoloader")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $root

python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --console `
    --name $Name `
    --icon (Join-Path $root "assets\loopayeh.ico") `
    --version-file (Join-Path $root "assets\version_info.txt") `
    --add-data "$root\site;site" `
    --distpath (Join-Path $root "dist") `
    --workpath (Join-Path $root "build") `
    --specpath (Join-Path $root "build") `
    (Join-Path $root "loopayeh_webkit_autoloader.py")

if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }
Get-Item -LiteralPath (Join-Path $root "dist\$Name.exe") | Select-Object FullName, Length, LastWriteTime
