@echo off
cd /d "%~dp0"
if exist sentinela.cmd (call sentinela.cmd painel) else (python -m sentinela painel)
