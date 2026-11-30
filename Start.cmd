@echo off
rem ALSecuro by ALSO Group - double-click to start. Local desktop app, no web server.
where pwsh >nul 2>nul
if errorlevel 1 (
  echo PowerShell 7 is required. Install it with:  winget install --id Microsoft.PowerShell
  pause
  exit /b 1
)
start "" pwsh -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File "%~dp0Start-ALSecuro.ps1"
