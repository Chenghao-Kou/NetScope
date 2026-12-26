@echo off
setlocal
cd /d "%~dp0"
set "PY=%~dp0.venv\Scripts\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" -m pip show pyinstaller >nul 2>nul || "%PY%" -m pip install pyinstaller
"%PY%" "%~dp0tools\build_package.py"
if errorlevel 1 (
    echo 打包失败，请查看上方日志。
    if "%~1" NEQ "nopause" pause
    exit /b 1
)
echo 打包完成！产物位于 dist\NetScope\ 及 dist\NetScope-v*-bundled-Nmap.zip
if "%~1" NEQ "nopause" pause
endlocal
