@echo off
setlocal EnableExtensions
cd /d "%~dp0"

echo ==================================================
echo  NULLPRINT — MSI BUILD
echo ==================================================

where py >nul 2>&1
if errorlevel 1 (
    echo Python launcher not found. Install 64-bit CPython 3.10+ first.
    exit /b 1
)

echo.
echo [1/4] Installing build toolchain ...
py -m pip install --upgrade pip >nul
py -m pip install --upgrade "cx_Freeze>=6.15,<8"

echo.
echo [2/4] Generating icon ...
py make_icon.py

echo.
echo [3/4] Cleaning previous build ...
if exist build rmdir /s /q build
if exist dist  rmdir /s /q dist

echo.
echo [4/4] Building MSI ...
py setup.py bdist_msi
if errorlevel 1 (
    echo.
    echo BUILD FAILED — see output above.
    exit /b 1
)

echo.
echo ==================================================
echo  BUILD COMPLETE
dir /b "build\MSI\*.msi"
echo.
echo  Install:   msiexec /i "build\MSI\NULLPRINT-1.0.0-win64.msi"
echo  Silent:    msiexec /i "...msi" /qn /norestart
echo  Uninstall: msiexec /x "...msi" /qn
echo ==================================================
endlocal