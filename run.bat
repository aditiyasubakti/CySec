@echo off
title Cyber Security Tool Suite
color 0A

REM Cek dependencies
pip show PyYAML >nul 2>&1
if errorlevel 1 (
    color 0E
    echo [WARNING] Dependencies belum terinstall!
    echo Installing...
    pip install -r requirements.txt
    echo.
)

echo Starting Cyber Security Tool Suite...
echo.
python main.py

if errorlevel 1 (
    color 0C
    echo.
    echo [ERROR] Aplikasi gagal berjalan!
    echo Pastikan semua dependencies terinstall.
    echo Jalankan install.bat terlebih dahulu.
    echo.
    pause
)