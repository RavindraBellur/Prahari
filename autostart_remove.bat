@echo off
setlocal
title Prahari - remove autostart
schtasks /Delete /TN "Prahari" /F
schtasks /Delete /TN "Prahari" /F >nul 2>&1
schtasks /Delete /TN "NetSentinel" /F
echo.
echo   Autostart removed.
pause
