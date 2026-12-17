@echo off
setlocal EnableExtensions
title NetFix
rem ============================================================
rem  NetFix launcher (command line, requests administrator rights)
rem
rem  - If not elevated, this script re-launches ITSELF through UAC
rem    with exactly the same arguments (quotes / spaces preserved),
rem    then runs NetFix.ps1.
rem  - This file is deliberately pure ASCII. cmd.exe decodes a batch
rem    file line by line using the *current* code page, so Chinese
rem    text in a UTF-8-without-BOM .bat can be mis-parsed right after
rem    "chcp 65001". Prompts here are English on purpose; all Chinese
rem    output comes from NetFix.ps1 (which is UTF-8 with BOM).
rem  - Keep CRLF line endings. Do NOT enable delayed expansion here:
rem    it would strip "!" characters inside arguments.
rem ============================================================

rem Remember the console code page so it can be restored on exit.
set "NETFIX_OLDCP="
for /f "delims=" %%c in ('chcp') do set "NETFIX_LINE=%%c"
for %%c in (%NETFIX_LINE%) do set "NETFIX_OLDCP=%%c"
chcp 65001 >nul 2>&1
cd /d "%~dp0"

rem Same administrator test as NetFix.ps1 (works even if the Server service is disabled).
powershell -NoProfile -ExecutionPolicy Bypass -Command "if(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){exit 0}else{exit 1}"
if not errorlevel 1 goto run

rem --- not elevated: re-launch this script with identical arguments via UAC ---
rem User data (this script's path and the raw %*) travels ONLY through
rem environment variables. The PowerShell command line contains no user
rem data, so quotes, spaces and apostrophes inside arguments reach the
rem elevated process exactly as typed (no \" or '' escaping needed).
echo [NetFix] Requesting administrator privileges (click Yes in the UAC prompt)...
set "NETFIX_SELF=%~f0"
set "NETFIX_ARGS=%*"
rem Start-Process rejects an empty -ArgumentList, so omit it when there are no arguments.
if not defined NETFIX_ARGS goto elevate_noargs
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:NETFIX_SELF -ArgumentList $env:NETFIX_ARGS -Verb RunAs" >nul 2>&1
goto elevate_check
:elevate_noargs
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:NETFIX_SELF -Verb RunAs" >nul 2>&1
:elevate_check
if errorlevel 1 (
    echo [NetFix] Elevation was cancelled or failed. Right-click NetFix.bat and choose "Run as administrator".
    set "NETFIX_EXIT=1"
    goto done
)
set "NETFIX_EXIT=0"
goto done

:run
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0NetFix.ps1" %*
set "NETFIX_EXIT=%errorlevel%"
goto done

:done
echo.
pause
if defined NETFIX_OLDCP chcp %NETFIX_OLDCP% >nul 2>&1
endlocal & exit /b %NETFIX_EXIT%
