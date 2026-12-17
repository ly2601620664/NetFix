@echo off
setlocal EnableExtensions
title NetFix - diagnosis
rem ============================================================
rem  NetFix read-only diagnosis (no administrator rights needed).
rem  Passes every argument through to: NetFix.ps1 -Diag
rem  Pure ASCII on purpose (see NetFix.bat). Keep CRLF endings.
rem ============================================================

rem Remember the console code page so it can be restored on exit.
set "NETFIX_OLDCP="
for /f "delims=" %%c in ('chcp') do set "NETFIX_LINE=%%c"
for %%c in (%NETFIX_LINE%) do set "NETFIX_OLDCP=%%c"
chcp 65001 >nul 2>&1
cd /d "%~dp0"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0NetFix.ps1" -Diag %*
set "NETFIX_EXIT=%errorlevel%"

echo.
pause
if defined NETFIX_OLDCP chcp %NETFIX_OLDCP% >nul 2>&1
endlocal & exit /b %NETFIX_EXIT%
