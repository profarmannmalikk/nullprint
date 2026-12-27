r"""
=================================================================
 NULLPRINT — MSI packaging (cx_Freeze)
=================================================================
 Build:   python setup.py bdist_msi
 Output:  build\MSI\NULLPRINT-<version>-win64.msi

 Requires a 64-bit CPython on Windows:
     py -m pip install --upgrade "cx_Freeze>=6.15,<8"
=================================================================
"""

import os
import sys
from pathlib import Path

from cx_Freeze import Executable, setup

# ------------------------------------------------------------------
# identity
# ------------------------------------------------------------------
APP_NAME    = "NULLPRINT"
VERSION     = "1.0.0"
PUBLISHER   = "NULLPRINT Bench"
DESCRIPTION = "Multi-fingerprint bench — identity masking for privacy research, QA and cross-environment testing"
HOMEPAGE    = "https://example.invalid/nullprint"
AUTHOR      = "NULLPRINT Bench"

# KEEP THIS STABLE across releases — Windows uses it to upgrade
# in place instead of installing side-by-side copies.
UPGRADE_CODE = "{8F3D2A71-5C64-4E19-9B7A-2D41C0F86E31}"

HERE = Path(__file__).parent.resolve()
APP_MAIN = HERE / "nullprint.py"
if not APP_MAIN.exists():
    sys.exit("nullprint.py not found — place setup.py next to the application file.")

IS_64 = sys.maxsize > 2**32
SUFFIX = "win64" if IS_64 else "win32"
MSI_NAME = f"{APP_NAME}-{VERSION}-{SUFFIX}"

# ------------------------------------------------------------------
# bundled data
# ------------------------------------------------------------------
include_files = []
for extra in ("README.md", "LICENSE.txt", "CHANGELOG.txt"):
    p = HERE / extra
    if p.exists():
        include_files.append((str(p), extra))

icon = HERE / "NULLPRINT.ico"
if not icon.exists():
    print("!! NULLPRINT.ico missing — run:  python make_icon.py")
    print("   continuing without a custom icon")
icon_file = str(icon) if icon.exists() else None

# ------------------------------------------------------------------
# build options
# ------------------------------------------------------------------
build_exe_options = {
    "packages": [
        "tkinter",
        "tkinter.ttk",
        "tkinter.filedialog",
        "tkinter.messagebox",
        "json",
        "hashlib",
        "argparse",
        "threading",
    ],
    "includes": [
        "tkinter.font",
        "tkinter.constants",
    ],
    "excludes": [
        # keep the payload lean — Playwright is intentionally NOT bundled;
        # the app detects its absence and offers install instructions.
        "playwright",
        "selenium",
        "PIL",
        "numpy",
        "matplotlib",
        "unittest",
        "test",
        "pydoc",
    ],
    "include_files": include_files,
    "optimize": 2,
    "silent": True,
}

bdist_msi_options = {
    # Add a desktop/start-menu friendly install root and a stable
    # upgrade identity so new builds replace old ones cleanly.
    "initial_target_dir": r"[ProgramFiles64Folder]\NULLPRINT" if IS_64
                          else r"[ProgramFilesFolder]\NULLPRINT",
    "upgrade_code": UPGRADE_CODE,
    "target_name": MSI_NAME,
    "add_to_path": False,
    "all_users": True,
    "install_icon": icon_file,
    "summary_data": {
        "author": AUTHOR,
        "subject": "Fingerprint identity bench",
        "comments": DESCRIPTION,
        "keywords": "fingerprint;privacy;qa;testing;nullprint",
    },
}

# ------------------------------------------------------------------
# executables — GUI + console twin for scripted / CI use
# ------------------------------------------------------------------
gui_exe = Executable(
    script=str(APP_MAIN),
    base="Win32GUI",
    target_name="NULLPRINT.exe",
    icon=icon_file,
    shortcut_name="NULLPRINT",
    shortcut_dir="ProgramMenuFolder",
    copyright=f"© 2026 {PUBLISHER}",
)

cli_exe = Executable(
    script=str(APP_MAIN),
    base="Console",
    target_name="NULLPRINT-CLI.exe",
    icon=icon_file,
    shortcut_name="NULLPRINT CLI",
    shortcut_dir="ProgramMenuFolder",
    copyright=f"© 2026 {PUBLISHER}",
)

setup(
    name=APP_NAME.lower(),
    version=VERSION,
    description=DESCRIPTION,
    author=AUTHOR,
    url=HOMEPAGE,
    options={
        "build_exe": build_exe_options,
        "bdist_msi": bdist_msi_options,
    },
    executables=[gui_exe, cli_exe],
)
