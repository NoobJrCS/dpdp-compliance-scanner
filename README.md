# DPDP Compliance Scanner — Standalone Desktop Edition

A native standalone desktop application for auditing websites against India's **Digital Personal Data Protection (DPDP) Act 2023**. 

Unlike the command-line web interface, this desktop edition runs inside a dedicated, native application window powered by **Microsoft Edge WebView2** (on Windows) and **WebKit** (on macOS), with **zero terminal interaction required** for end users.

---

## Key Features

* **Native Desktop GUI**: Runs in an isolated OS window with custom window controls, dark/light theme switching, and real-time streaming progress logs.
* **No WeasyPrint / C-Library Dependencies**: PDF reports are generated directly using Playwright's headless printing engine—completely eliminating GTK, Pango, and Cairo installation hurdles.
* **Smart Browser Automation**: Leverages the system's pre-installed Microsoft Edge (`channel="msedge"`) or Chrome, meaning the app scans immediately without downloading separate 180MB browser binaries.
* **Persistent Compliance Archive**: Generated corporate audit PDFs are automatically saved to `~/Documents/DPDP_Compliance_Reports/`. Click the **📁 My Reports** button in the app header to open the folder directly in Windows File Explorer or macOS Finder.
* **100% Isolated Architecture**: Maintained in its own self-contained directory without altering the core CLI project repository.

---

## Quick Start (Run from Source)

### Prerequisites
* Python 3.10, 3.11, 3.12, or 3.13+
* Windows 10/11, macOS, or Linux

### 1. Setup Virtual Environment
```bash
python -m venv venv

# Windows
.\venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Launch the Desktop App
```bash
python desktop_app.py
```
A native application window will open automatically at 1280x850 resolution.

---

## Building Standalone Executables (.exe / .dmg)

### On Windows (.exe)
Double-click `build_windows_exe.bat` or run PowerShell:
```powershell
.\build_windows_exe.ps1
```
The compiled, standalone distributable application will be created at:
`dist\DPDP_Compliance_Scanner\DPDP_Compliance_Scanner.exe`

### On macOS (.app / .dmg)
```bash
chmod +x build_macos_app.sh
./build_macos_app.sh
```

---

## Project Structure

```
dpdp-compliance-desktop/
├── desktop_app.py          # Desktop window lifecycle & PyWebView launcher
├── app.py                  # Flask backend with desktop & SSE endpoints
├── utils_paths.py          # PyInstaller sys._MEIPASS & reports path resolver
├── crawler.py              # Playwright-backed site crawler & bot gate detection
├── auditor.py              # Rule-based compliance verification engine
├── rules.py                # 12 DPDP statutory audit rules
├── tracker_audit.py        # Passive pre-consent ad tracker & telemetry auditor
├── reporter.py             # Playwright corporate PDF report generator
├── scorer.py               # Risk grading (0-100 score, A-F grade)
├── robots_check.py         # robots.txt compliance checker
├── verifier.py             # DPO contact and grievance officer verifier
├── requirements.txt        # Cleaned desktop dependencies (no WeasyPrint)
├── dpdp_desktop.spec       # PyInstaller build specification
├── build_windows_exe.bat   # Windows 1-click build batch script
├── build_windows_exe.ps1   # PowerShell build script
├── build_macos_app.sh      # macOS build script
├── static/                 # CSS styling, dark mode, frontend JS
└── templates/              # HTML templates (web UI and PDF report)
```
