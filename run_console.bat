@echo off
setlocal
cd /d "%~dp0"
set "VENV_DIR=%~dp0.venv"
if not exist "%VENV_DIR%\Scripts\python.exe" (
    echo [NetScope] 首次运行，正在创建 .venv 虚拟环境...
    python -m venv "%VENV_DIR%" || (echo 创建虚拟环境失败，请确认已安装 Python 3.10+ & pause & exit /b 1)
    "%VENV_DIR%\Scripts\python.exe" -m pip install -r "%~dp0requirements.txt" || (echo 依赖安装失败 & pause & exit /b 1)
)
"%VENV_DIR%\Scripts\python.exe" "%~dp0main.py"
if errorlevel 1 pause
endlocal
