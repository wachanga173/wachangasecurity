@echo off
rem Switch console to UTF-8; otherwise the comments in this file would be mojibake in a GBK terminal.
chcp 65001 >nul 2>&1
rem WACHANGA supervisor start script (Windows)
rem
rem Usage:
rem   start.bat                  run in foreground (Ctrl-C to stop)
rem   start.bat -addr :9000      extra arguments are passed through to wachanga as-is
rem
rem It does only one thing: run wachanga.exe and, after the process exits, decide by exit code whether to start it again.
rem
rem   0      normal user stop     -> exit loop
rem   75     program requested restart     -> rerun immediately (page clicked "one-click update" or "rollback")
rem   other  crash               -> backoff rerun (1->2->4… up to 60 seconds)
rem
rem Download, SHA256 validation, and swap are NOT done here; all of that is done by wachanga itself on startup
rem (selfupdate package). The script stays deliberately dumb; see the header of start.sh.

setlocal enabledelayedexpansion
cd /d "%~dp0"

set "BIN=wachanga.exe"
if not exist "%BIN%" if exist "artex.exe" set "BIN=artex.exe"
if not exist "%BIN%" (
	echo [wachanga] executable not found: %BIN% 1>&2
	exit /b 1
)

set "RESTART_CODE=75"
set "MAX_DELAY=60"
set /a delay=1

:loop
"%BIN%" %*
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
	echo [wachanga] exited normally
	exit /b 0
)

if "!code!"=="%RESTART_CODE%" (
	rem update/rollback already prepared: after rerunning, wachanga completes the swap on startup.
	echo [wachanga] restart requested (applying new version)…
	set /a delay=1
	goto loop
)

echo [wachanga] abnormal exit ^(code=!code!^), restarting in !delay!s 1>&2
rem timeout fails in a redirected console, so use ping as a fallback (a delay of N seconds needs N+1 pings).
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
