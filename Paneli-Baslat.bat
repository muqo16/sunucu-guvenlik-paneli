@echo off
chcp 65001 >nul
title Sunucu Guvenlik Paneli
cd /d "%~dp0"

rem Python'u bul (python, olmazsa py)
set "PY=python"
where python >nul 2>nul || set "PY=py"
where %PY% >nul 2>nul || (
  echo Python bulunamadi. https://www.python.org adresinden kurun ve tekrar deneyin.
  pause
  exit /b 1
)

rem paramiko (SSH kutuphanesi) yoksa kur
%PY% -c "import paramiko" >nul 2>nul || (
  echo paramiko kurulu degil, kuruluyor...
  %PY% -m pip install -r requirements.txt
)

echo.
echo Panel aciliyor: http://127.0.0.1:8787
echo Kapatmak icin bu pencerede Ctrl+C'ye basin veya pencereyi kapatin.
echo.
%PY% panel.py
echo.
pause
