#!/bin/bash
# build_macos_app.sh
# ---------------------------------------------------------------------------
# Automated macOS Standalone .app / .dmg Builder
# ---------------------------------------------------------------------------

set -e

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$DIR"

echo "============================================================"
echo "  DPDP Compliance Scanner — macOS Desktop App Builder"
echo "============================================================"

# 1. Setup Virtual Environment
if [ ! -d "venv" ]; then
    echo "[1/4] Creating virtual environment..."
    python3 -m venv venv
fi

source venv/bin/activate

# 2. Install dependencies
echo "[2/4] Installing dependencies..."
pip install --upgrade pip
pip install -r requirements.txt

# 3. Clean previous builds
echo "[3/4] Cleaning previous builds..."
rm -rf build dist

# 4. Run PyInstaller
echo "[4/4] Building macOS Application Bundle..."
pyinstaller dpdp_desktop.spec --clean --noconfirm --windowed

if [ -d "dist/DPDP_Compliance_Scanner.app" ] || [ -d "dist/DPDP_Compliance_Scanner" ]; then
    echo "============================================================"
    echo "  BUILD SUCCESSFUL!"
    echo "  App bundle created in dist/"
    echo "============================================================"
else
    echo "[ERROR] Build failed."
    exit 1
fi
