# build_installer.ps1
# -------------------------------------------------------------
# Compiles the DPDP Compliance Scanner Inno Setup installer.
# -------------------------------------------------------------

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  DPDP COMPLIANCE SCANNER - WINDOWS INSTALLER BUILDER     " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$distDir = "$PSScriptRoot\dist\DPDP_Compliance_Scanner"
$exePath = "$distDir\DPDP_Compliance_Scanner.exe"

if (-not (Test-Path $exePath)) {
    Write-Host "[ERROR] Executable not found at $exePath." -ForegroundColor Red
    Write-Host "Please build the application first: .\venv\Scripts\pyinstaller dpdp_desktop.spec --clean --noconfirm" -ForegroundColor Yellow
    exit 1
}

# Search for ISCC.exe (Inno Setup Compiler)
$isccCandidates = @(
    "ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
    "${env:LocalAppData}\Programs\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 5\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 5\ISCC.exe"
)

$isccPath = $null
foreach ($cand in $isccCandidates) {
    if (Get-Command $cand -ErrorAction SilentlyContinue) {
        $isccPath = $cand
        break
    }
    if (Test-Path $cand) {
        $isccPath = $cand
        break
    }
}

if ($isccPath) {
    Write-Host "[OK] Located Inno Setup Compiler: $isccPath" -ForegroundColor Green
    Write-Host "Compiling installer from installer\setup_script.iss..." -ForegroundColor Yellow
    $issScript = "$PSScriptRoot\installer\setup_script.iss"
    & $isccPath $issScript
    if ($LASTEXITCODE -eq 0) {
        $setupExe = "$PSScriptRoot\dist\DPDP_Compliance_Scanner_Setup_v2.0.exe"
        Write-Host "==========================================================" -ForegroundColor Green
        Write-Host "  INSTALLER COMPILED SUCCESSFULLY!" -ForegroundColor Green
        Write-Host "  Location: $setupExe" -ForegroundColor Green
        Write-Host "==========================================================" -ForegroundColor Green
    } else {
        Write-Host "[ERROR] Inno Setup compilation failed with exit code $LASTEXITCODE" -ForegroundColor Red
    }
} else {
    Write-Host "[INFO] Inno Setup (ISCC.exe) is not currently installed." -ForegroundColor Yellow
    Write-Host "To compile the full Windows Setup installer, install Inno Setup:" -ForegroundColor White
    Write-Host "  winget install JRSoftware.InnoSetup" -ForegroundColor Cyan
    Write-Host "or download installer from: https://jrsoftware.org/isdl.php" -ForegroundColor White
    Write-Host ""

    # Check for 7-Zip SFX portable installer as immediate alternative
    $sevenZip = "C:\Program Files\7-Zip\7z.exe"
    $sfxModule = "C:\Program Files\7-Zip\7z.sfx"
    if ((Test-Path $sevenZip) -and (Test-Path $sfxModule)) {
        Write-Host "[INFO] 7-Zip detected. Building Single-File Portable Archive..." -ForegroundColor Cyan
        $portableExe = "$PSScriptRoot\dist\DPDP_Compliance_Scanner_Portable.exe"
        if (Test-Path $portableExe) { Remove-Item $portableExe -Force }
        $sfxArg = "-sfx$sfxModule"
        & $sevenZip a $sfxArg -mx=7 $portableExe "$distDir\*" | Out-Null
        if (Test-Path $portableExe) {
            $mb = [math]::Round((Get-Item $portableExe).Length / 1MB, 1)
            Write-Host "==========================================================" -ForegroundColor Green
            Write-Host "  PORTABLE SFX EXECUTABLE CREATED SUCCESSFULLY! ($mb MB)" -ForegroundColor Green
            Write-Host "  Location: $portableExe" -ForegroundColor Green
            Write-Host "==========================================================" -ForegroundColor Green
        }
    }
}
