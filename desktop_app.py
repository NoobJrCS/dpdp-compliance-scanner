# desktop_app.py
# ---------------------------------------------------------------------------
# DPDP Compliance Scanner — Standalone Desktop Application Entry Point
#
# Smart Hybrid Desktop Launcher:
#   1. Spawns dedicated Waitress WSGI server on an ephemeral loopback port.
#   2. Proactively checks if Edge WebView2 runtime is functional on disk.
#      - If functional: launches native PyWebView with EdgeChromium.
#      - If missing or uninstalled: launches Dedicated Chromium App Mode
#        using Google Chrome or Playwright's Chromium binary.
#      - Deprecated Internet Explorer (MSHTML) is strictly avoided so the UI
#        never suffers from a blank white screen.
# ---------------------------------------------------------------------------

import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

import os
import time
import socket
import logging
import platform
import threading
import subprocess
import webbrowser
import urllib.request
import urllib.error
from pathlib import Path

from app import app
from utils_paths import get_resource_path, get_reports_dir

# Configure persistent logging for diagnosis
LOG_DIR = get_reports_dir()
LOG_FILE = LOG_DIR / "desktop_app.log"

class FlushingFileHandler(logging.FileHandler):
    def emit(self, record):
        super().emit(record)
        self.flush()

root_logger = logging.getLogger()
root_logger.setLevel(logging.INFO)

file_handler = FlushingFileHandler(str(LOG_FILE), encoding="utf-8")
file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
root_logger.addHandler(file_handler)

console_handler = logging.StreamHandler()
console_handler.setLevel(logging.INFO)
root_logger.addHandler(console_handler)


def find_free_port() -> int:
    """Finds an unused ephemeral port on loopback."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_server(port: int):
    """
    Runs the Flask application via Waitress WSGI server in a background thread.
    """
    logging.info(f"Starting Waitress server on 127.0.0.1:{port}...")
    try:
        from waitress import serve
        serve(app, host="127.0.0.1", port=port, threads=8, _quiet=True)
    except Exception as e:
        logging.warning(f"Waitress failed ({e}). Falling back to Flask built-in server.")
        app.run(host="127.0.0.1", port=port, threaded=True, debug=False)


def wait_for_server(port: int, max_attempts: int = 60, delay: float = 0.1) -> bool:
    """Polls the /health endpoint until the local server is ready to accept requests."""
    health_url = f"http://127.0.0.1:{port}/health"
    for _ in range(max_attempts):
        try:
            with urllib.request.urlopen(health_url, timeout=0.5) as resp:
                if resp.status == 200:
                    logging.info(f"Local server responded OK on port {port}.")
                    return True
        except Exception:
            time.sleep(delay)
    return False


def is_webview2_operational() -> bool:
    """
    Pre-flight check: tests if Microsoft Edge WebView2 runtime is installed
    and functional on the system without throwing a FileNotFoundException.
    """
    if platform.system() != "Windows":
        return True

    try:
        import clr
        from webview.util import interop_dll_path
        clr.AddReference(interop_dll_path("Microsoft.Web.WebView2.Core.dll"))
        from Microsoft.Web.WebView2.Core import CoreWebView2Environment
        ver = CoreWebView2Environment.GetAvailableBrowserVersionString()
        logging.info(f"Verified working WebView2 Runtime version: {ver}")
        return bool(ver)
    except Exception as e:
        logging.info(f"Edge WebView2 Runtime is not operational on this system: {e}")
        return False


def find_chromium_browser() -> str | None:
    """
    Scans the system for an available Chromium-based browser executable
    to power dedicated App Mode windowing.
    """
    local_appdata = os.environ.get("LOCALAPPDATA", "")
    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")

    candidates = [
        # Google Chrome
        os.path.join(program_files, "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(program_files_x86, "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(local_appdata, "Google", "Chrome", "Application", "chrome.exe"),
        # Microsoft Edge
        os.path.join(program_files_x86, "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(program_files, "Microsoft", "Edge", "Application", "msedge.exe"),
        os.path.join(local_appdata, "Microsoft", "Edge", "Application", "msedge.exe"),
        # Brave
        os.path.join(program_files, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
    ]

    # Check for Playwright Chromium builds
    playwright_dir = Path.home() / "AppData" / "Local" / "ms-playwright"
    if playwright_dir.exists():
        for ch in sorted(playwright_dir.glob("chromium-*/chrome-win/chrome.exe"), reverse=True):
            candidates.append(str(ch))

    # macOS paths
    if platform.system() == "Darwin":
        candidates.extend([
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ])

    for c in candidates:
        if c and os.path.isfile(c):
            logging.info(f"Selected Chromium engine for App Mode: {c}")
            return c

    return None


def launch_chromium_app_mode(url: str, browser_exe: str) -> int:
    """
    Launches the application URL in dedicated standalone App Mode.
    Produces a clean, native desktop window without address bar or tabs.
    """
    profile_dir = Path.home() / "AppData" / "Local" / "DPDP_Compliance_AppProfile"
    profile_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        browser_exe,
        f"--app={url}",
        f"--user-data-dir={profile_dir}",
        "--window-size=1280,850",
        "--window-position=80,40",
        "--disable-extensions",
        "--disable-sync",
        "--disable-background-networking",
        "--no-first-run",
        "--no-default-browser-check",
    ]

    logging.info(f"Launching Dedicated Chromium App Window: {' '.join(cmd)}")
    try:
        proc = subprocess.Popen(cmd)
        return proc.wait()
    except Exception as e:
        logging.error(f"Failed to launch Chromium App Mode: {e}")
        return 1


def launch_pywebview(url: str) -> bool:
    """
    Launches the interface using PyWebView backed by EdgeChromium.
    """
    try:
        import webview
        window = webview.create_window(
            title="DPDP Compliance Scanner — Standalone Desktop Edition",
            url=url,
            width=1280,
            height=850,
            min_size=(960, 640),
            resizable=True,
            text_select=True,
        )

        logging.info("Starting PyWebView with EdgeChromium backend...")
        if platform.system() == "Windows":
            webview.start(gui="edgechromium", debug=False)
        else:
            webview.start(debug=False)
        return True
    except Exception as e:
        logging.warning(f"PyWebView start failed ({e}).")
        return False


def main():
    logging.info("=" * 60)
    logging.info("DPDP Compliance Scanner Desktop starting up...")
    logging.info(f"OS: {platform.system()} {platform.release()} ({platform.architecture()[0]})")
    logging.info(f"Python: {sys.version}")
    logging.info(f"Frozen executable: {getattr(sys, 'frozen', False)}")

    port = find_free_port()
    url = f"http://127.0.0.1:{port}"

    # Start Flask WSGI server in background daemon thread
    server_thread = threading.Thread(target=run_server, args=(port,), daemon=True)
    server_thread.start()

    # Wait for the backend to become responsive
    if not wait_for_server(port):
        logging.critical(f"Local server on port {port} failed to start within timeout.")
        sys.exit(1)

    # 1. Check if Edge WebView2 is genuinely functional
    if is_webview2_operational():
        logging.info("Edge WebView2 is operational. Launching PyWebView...")
        success = launch_pywebview(url)
        if success:
            logging.info("PyWebView closed cleanly.")
            return

    # 2. Dedicated Chromium App Mode (Standard Google Chrome or Playwright Chromium)
    logging.info("Activating Dedicated Chromium App Mode window...")
    browser_exe = find_chromium_browser()
    if browser_exe:
        launch_chromium_app_mode(url, browser_exe)
    else:
        # 3. Last-resort fallback: open default browser
        logging.warning("No local Chromium binary found. Opening in system default browser.")
        webbrowser.open(url)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass

    logging.info("DPDP Compliance Scanner Desktop closed cleanly.")


if __name__ == "__main__":
    main()
