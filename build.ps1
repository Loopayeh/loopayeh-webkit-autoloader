# Builds dist\<Name>.exe (single-file Windows console app) with PyInstaller.
# Usage:  powershell -ExecutionPolicy Bypass -File build.ps1 [-Name loopayeh-webkit-autoloader]
#
# The loose site/ folder is never added to the exe.  It is first packed into the
# encrypted sitebundle.bin (zlib + XOR stream + integrity tag, see sitebundle.py)
# and only that bundle is embedded as PyInstaller data.
param([string]$Name = "loopayeh-webkit-autoloader")
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $root

$bundle = Join-Path $root "sitebundle.bin"
python (Join-Path $root "sitebundle.py") --site (Join-Path $root "site") --out $bundle
if ($LASTEXITCODE -ne 0) { throw "sitebundle.py failed with exit code $LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $bundle)) { throw "sitebundle.bin was not created: $bundle" }

python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --console `
    --optimize 2 `
    --name $Name `
    --icon (Join-Path $root "assets\loopayeh.ico") `
    --version-file (Join-Path $root "assets\version_info.txt") `
    --add-data "$bundle;." `
    --distpath (Join-Path $root "dist") `
    --workpath (Join-Path $root "build") `
    --specpath (Join-Path $root "build") `
    (Join-Path $root "loopayeh_webkit_autoloader.py")

if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }
Get-Item -LiteralPath (Join-Path $root "dist\$Name.exe") | Select-Object FullName, Length, LastWriteTime
