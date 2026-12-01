@echo off
setlocal
rem ALSecuro by ALSO Group - double-click to start. Opens the local console in your browser (127.0.0.1 only).
set "ASO_PWSH="
where pwsh >nul 2>nul && set "ASO_PWSH=pwsh"
if not defined ASO_PWSH if exist "%LOCALAPPDATA%\ALSecuro\pwsh\pwsh.exe" set "ASO_PWSH=%LOCALAPPDATA%\ALSecuro\pwsh\pwsh.exe"
if defined ASO_PWSH goto :run

echo.
echo ALSecuro needs PowerShell 7, which is not installed on this computer.
echo It can be installed just for your own user (in your profile folder).
echo No administrator rights are needed.
echo.
choice /c YN /m "Install PowerShell 7 for your user now"
if errorlevel 2 goto :manual
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\Install-PowerShell.ps1"
if exist "%LOCALAPPDATA%\ALSecuro\pwsh\pwsh.exe" set "ASO_PWSH=%LOCALAPPDATA%\ALSecuro\pwsh\pwsh.exe"
if defined ASO_PWSH goto :run

:manual
echo.
echo Install PowerShell 7 yourself, then start this file again:
echo   - with administrator rights:  winget install --id Microsoft.PowerShell
echo   - or download the ZIP from https://github.com/PowerShell/PowerShell/releases
echo     (PowerShell-7.x-win-x64.zip) and unpack it to  %LOCALAPPDATA%\ALSecuro\pwsh
echo.
pause
exit /b 1

:run
rem Files downloaded from the internet can be blocked by Windows ("unknown publisher"); unblock them once.
if not exist "%~dp0.unblocked" (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath '%~dp0' -Recurse -File | Unblock-File -ErrorAction SilentlyContinue" >nul 2>nul
  echo done> "%~dp0.unblocked"
)
set POWERSHELL_TELEMETRY_OPTOUT=1
start "" "%ASO_PWSH%" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0Start-ALSecuro.ps1"
endlocal
