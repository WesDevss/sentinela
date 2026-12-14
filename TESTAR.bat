@echo off
title Testar Sentinela
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0testar.ps1" %*
echo.
pause
