@echo off
cd /d "%~dp0"
py -m pip install -r requirements.txt pyinstaller
if errorlevel 1 goto fail
py -m PyInstaller --noconfirm --clean --onedir --windowed --name PhishScan --add-data "index.html;." --add-data "samples;samples" desktop.py
if errorlevel 1 goto fail
echo Build complete. Open dist\PhishScan\PhishScan.exe
pause
exit /b 0
:fail
echo Build failed. Send a screenshot of this window.
pause
exit /b 1
