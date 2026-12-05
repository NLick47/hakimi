@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion

cd /d "%~dp0"

echo ========================================
echo   自动安装 uv
echo ========================================
echo.

REM 检查 uv 是否已安装
where uv >nul 2>nul
if %errorlevel%==0 (
    echo [信息] 检测到已安装 uv：
    uv --version
    goto :ready
)

echo [信息] 未检测到 uv，开始安装...
echo.

REM 优先尝试通过 pip 安装
where pip >nul 2>nul
if %errorlevel%==0 (
    echo [信息] 使用 pip 安装 uv...
    pip install uv
    if !errorlevel!==0 goto :check_uv
    echo [警告] pip 安装失败，尝试其他方式...
)

REM 尝试通过 Python 模块方式安装
where python >nul 2>nul
if %errorlevel%==0 (
    echo [信息] 使用 python -m pip 安装 uv...
    python -m pip install uv
    if !errorlevel!==0 goto :check_uv
    echo [警告] python -m pip 安装失败...
)

REM 尝试官方安装脚本（PowerShell）
echo [信息] 尝试使用官方安装脚本...
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://astral.sh/uv/install.ps1 | iex"
if !errorlevel!==0 (
    echo [错误] uv 安装失败，请检查网络或手动安装。
    echo 官方安装说明：https://docs.astral.sh/uv/getting-started/installation/
    pause
    exit /b 1
)

REM 官方脚本安装后通常位于用户目录，尝试加入 PATH
if exist "%USERPROFILE%\.local\bin\uv.exe" (
    set "PATH=%USERPROFILE%\.local\bin;%PATH%"
)

:check_uv
where uv >nul 2>nul
if %errorlevel% neq 0 (
    if exist "%USERPROFILE%\.local\bin\uv.exe" (
        set "PATH=%USERPROFILE%\.local\bin;%PATH%"
    )
)

where uv >nul 2>nul
if %errorlevel% neq 0 (
    echo [错误] 安装后仍无法找到 uv 命令，请重新打开终端或手动配置 PATH。
    pause
    exit /b 1
)

echo.
echo [成功] uv 安装完成：
uv --version
echo.

:ready
echo ========================================
echo   uv 已就绪，当前目录：%cd%
echo   可在此直接输入命令，例如：
echo     uv run ip_probe.py twitter.com --verbose
echo     uv run ip_probe.py twitter.com --verbose --out-dir ./probe-out
echo     uv run ip_probe.py twitter.com --verbose --manual-ip 1.2.3.4 --sni cloudflare-ech.com
echo   输入 exit 退出。
echo ========================================
echo.

cmd /k
