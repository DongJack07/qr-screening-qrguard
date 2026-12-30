@echo off
chcp 65001 >nul
setlocal
set "PROJ=C:\Users\lenovo\Desktop\ProgramCyb\qrguard"
set "PY=%PROJ%\venv\Scripts\python.exe"
set "IMG=%~1"
if "%IMG%"=="" (
  echo.
  echo   qrguard - QR code safety check
  echo   Drag a QR image onto this file, or paste the path below.
  echo.
  set /p IMG="Image path: "
)
if not exist "%IMG%" (
  echo.
  echo   ERROR: file not found: %IMG%
  pause
  exit /b 1
)
set "OUT=%IMG%.report.html"
echo.
echo   Scanning: %IMG%
echo.
"%PY%" -m qrguard scan "%IMG%" --proxy auto --net-step-timeout 8 --html-out "%OUT%"
echo.
echo   HTML report: %OUT%
start "" "%OUT%"
echo.
pause
