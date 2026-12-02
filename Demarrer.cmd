@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
 py -3.11 -m venv .venv || python -m venv .venv || exit /b 1
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt || (pause & exit /b 1)
echo Ouvrir http://127.0.0.1:8766 dans votre navigateur
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Console.ps1"
pause
