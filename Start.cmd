@echo off
rem ALSecuro by ALSO Group - double-click to start. Opens the local console in your browser (127.0.0.1 only).
where pwsh >nul 2>nul
if errorlevel 1 (
  echo PowerShell 7 is required. Install it with:  winget install --id Microsoft.PowerShell
  pause
  exit /b 1
)
set POWERSHELL_TELEMETRY_OPTOUT=1
start "" pwsh -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0Start-ALSecuro.ps1"
