# -*- mode: python ; coding: utf-8 -*-
# dpdp_desktop.spec
# ---------------------------------------------------------------------------
# PyInstaller specification for DPDP Compliance Scanner Desktop Edition
# ---------------------------------------------------------------------------

import sys
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

block_cipher = None
BASE_DIR = Path.cwd()

# Collect bundled data files
datas = [
    (str(BASE_DIR / 'templates'), 'templates'),
    (str(BASE_DIR / 'static'), 'static'),
    (str(BASE_DIR / 'assets'), 'assets'),
]

# Hidden imports required by dynamic dispatch in pywebview, waitress, and playwright
hiddenimports = [
    'waitress',
    'waitress.adjustments',
    'waitress.channel',
    'waitress.server',
    'webview',
    'webview.platforms.edgechromium',
    'webview.platforms.winforms',
    'playwright',
    'playwright.sync_api',
    'jinja2',
    'bs4',
    'lxml',
    'dns',
    'dns.resolver',
    'dns.rdatatype',
    'urllib.parse',
    'urllib.request',
    'branding_manager',
    'batch_scanner',
    'tracker_audit',
    'utils_paths',
    'history_db',
    'sqlite3',
]

# Collect spacy if installed
try:
    datas += collect_data_files('spacy')
    hiddenimports += collect_submodules('spacy')
except Exception:
    pass

a = Analysis(
    ['desktop_app.py'],
    pathex=[str(BASE_DIR)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['weasyprint', 'tkinter', 'matplotlib', 'scipy', 'webview.platforms.mshtml'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='DPDP_Compliance_Scanner',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,               # Set to False to suppress the console window
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(BASE_DIR / 'assets' / 'app_icon.ico'),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='DPDP_Compliance_Scanner',
)
