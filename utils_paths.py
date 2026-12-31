# utils_paths.py
# ---------------------------------------------------------------------------
# Path resolution utility for DPDP Compliance Scanner Desktop
#
# Supports both:
#   1. Running from source: python desktop_app.py
#   2. Frozen PyInstaller executables: sys._MEIPASS bundles
# ---------------------------------------------------------------------------

import os
import sys
import platform
import subprocess
from pathlib import Path


def get_base_dir() -> Path:
    """
    Returns the root directory where the application and its bundled assets reside.
    Inside PyInstaller bundles, this points to sys._MEIPASS.
    """
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS).resolve()
    return Path(__file__).resolve().parent


def get_resource_path(relative_path: str = "") -> Path:
    """
    Returns the absolute path to a bundled resource (templates, static, etc.)
    """
    base = get_base_dir()
    if relative_path:
        return (base / relative_path).resolve()
    return base


def get_reports_dir() -> Path:
    """
    Returns the persistent directory where generated PDF reports are saved.
    Uses ~/Documents/DPDP_Compliance_Reports to ensure reports are never wiped
    when temp directories or application updates occur.
    Falls back to a local 'reports' directory if Documents is inaccessible.
    """
    try:
        docs_dir = Path.home() / "Documents" / "DPDP_Compliance_Reports"
        docs_dir.mkdir(parents=True, exist_ok=True)
        return docs_dir
    except Exception:
        local_dir = get_base_dir() / "reports"
        local_dir.mkdir(parents=True, exist_ok=True)
        return local_dir


def open_folder_in_file_manager(target_path: Path):
    """
    Opens the target file or directory in the native OS file manager
    (File Explorer on Windows, Finder on macOS, xdg-open on Linux).
    """
    path_str = str(target_path.resolve())
    system = platform.system()
    try:
        if system == "Windows":
            os.startfile(path_str)
        elif system == "Darwin":
            subprocess.run(["open", path_str], check=False)
        else:
            subprocess.run(["xdg-open", path_str], check=False)
    except Exception as e:
        print(f"[utils_paths] Could not open file manager for {path_str}: {e}")


def send_os_notification(title: str, message: str):
    """
    Displays a native Windows toast notification using PowerShell WinRT API,
    or macOS Notification Center via AppleScript. Runs asynchronously without blocking.
    """
    system = platform.system()
    if system == "Windows":
        try:
            safe_title = title.replace('"', '\"').replace("'", "''")
            safe_msg = message.replace('"', '\"').replace("'", "''")
            ps_cmd = f"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$textNodes = $template.GetElementsByTagName("text")
$textNodes.Item(0).AppendChild($template.CreateTextNode("{safe_title}")) | Out-Null
$textNodes.Item(1).AppendChild($template.CreateTextNode("{safe_msg}")) | Out-Null
$toast = [Windows.UI.Notifications.ToastNotification]::new($template)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\\WindowsPowerShell\\v1.0\\powershell.exe").Show($toast)
"""
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            subprocess.Popen(
                ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_cmd],
                creationflags=creation_flags
            )
        except Exception as e:
            print(f"[utils_paths] Toast notification failed: {e}")
    elif system == "Darwin":
        try:
            safe_title = title.replace('"', '\"')
            safe_msg = message.replace('"', '\"')
            subprocess.Popen(["osascript", "-e", f'display notification "{safe_msg}" with title "{safe_title}"'])
        except Exception:
            pass
