# build_windows_exe.ps1
# ---------------------------------------------------------------------------
# Automated Windows Standalone Executable Builder
#
# Sets up isolated desktop venv, installs dependencies, and runs PyInstaller.
# ---------------------------------------------------------------------------

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  DPDP Compliance Scanner — Windows Desktop App Builder" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

$DesktopDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $DesktopDir

$VenvDir = Join-Path $DesktopDir "venv"
$PythonExe = Join-Path $VenvDir "Scripts\python.exe"
$PipExe = Join-Path $VenvDir "Scripts\pip.exe"
$PyInstallerExe = Join-Path $VenvDir "Scripts\pyinstaller.exe"

# 1. Setup Virtual Environment if not present
if (-not (Test-Path $PythonExe)) {
    Write-Host "[1/4] Creating dedicated virtual environment in $VenvDir..." -ForegroundColor Yellow
    python -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERROR] Failed to create virtual environment." -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "[1/4] Using existing virtual environment: $VenvDir" -ForegroundColor Green
}

# 2. Upgrade pip and install requirements
Write-Host "[2/4] Installing dependencies from requirements.txt..." -ForegroundColor Yellow
& $PipExe install --upgrade pip
& $PipExe install -r requirements.txt
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Failed to install dependencies." -ForegroundColor Red
    exit 1
}

# 3. Clean previous build artifacts
Write-Host "[3/4] Cleaning previous build folders..." -ForegroundColor Yellow
Remove-Item -Path (Join-Path $DesktopDir "build") -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path (Join-Path $DesktopDir "dist") -Recurse -Force -ErrorAction SilentlyContinue

# 4. Run PyInstaller
Write-Host "[4/4] Compiling Standalone Desktop Application with PyInstaller..." -ForegroundColor Yellow
& $PyInstallerExe dpdp_desktop.spec --clean --noconfirm
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] PyInstaller compilation failed." -ForegroundColor Red
    exit 1
}

$OutputDir = Join-Path $DesktopDir "dist\DPDP_Compliance_Scanner"
$OutputExe = Join-Path $OutputDir "DPDP_Compliance_Scanner.exe"

if (Test-Path $OutputExe) {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Green
    Write-Host "  BUILD SUCCESSFUL!" -ForegroundColor Green
    Write-Host "  Application Executable : $OutputExe" -ForegroundColor Green
    Write-Host "  Distributable Folder   : $OutputDir" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Green
} else {
    Write-Host "[ERROR] Build finished but $OutputExe was not found." -ForegroundColor Red
    exit 1
}
