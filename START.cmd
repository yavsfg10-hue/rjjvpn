@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo rjjVPN: установка каскада на двух VPS
echo.
echo 1 - Сначала проверить серверы
echo 2 - Тестовая установка на два чистых VPS
echo 3 - Выход
echo.
choice /C 123 /N /M "Выберите 1, 2 или 3: "
if errorlevel 3 exit /b 0
if errorlevel 2 goto install
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Run.ps1" -Check
goto finish
:install
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Run.ps1"
:finish
echo.
pause
