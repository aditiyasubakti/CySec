@echo off
title Cyber Security Tool - Installer
color 0A

echo ============================================
echo   Cyber Security Tool Suite - Installer
echo ============================================
echo.

REM Cek apakah Python terinstall
python --version >nul 2>&1
if errorlevel 1 (
    color 0C
    echo [ERROR] Python tidak terinstall!
    echo Download dari: https://www.python.org/downloads/
    echo.
    pause
    exit /b 1
)

echo [OK] Python terinstall
python --version
echo.

REM Cek apakah pip terinstall
pip --version >nul 2>&1
if errorlevel 1 (
    color 0C
    echo [ERROR] pip tidak terinstall!
    echo Jalankan: python -m ensurepip --upgrade
    echo.
    pause
    exit /b 1
)

echo [OK] pip terinstall
pip --version
echo.

REM Upgrade pip
echo [*] Upgrading pip...
python -m pip install --upgrade pip
echo.

REM Install dependencies
echo [*] Installing dependencies...
pip install -r requirements.txt
echo.

REM Cek hasil instalasi
echo [*] Checking installed packages...
pip list | findstr "PyYAML certifi"
echo.

color 0A
echo ============================================
echo   Installation Complete!
echo ============================================
echo.
echo Untuk menjalankan aplikasi:
echo   1. Double-click run.bat
echo   2. Atau ketik: python main.py
echo.
pause