@echo off
title Desinstalar Sentinela
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0instalar.ps1" -Remover -Destino "%~dp0."
echo.
pause
