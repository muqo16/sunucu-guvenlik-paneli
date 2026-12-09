@echo off
chcp 65001 >nul
title Sunucu Guvenlik Paneli - DEMO
cd /d "%~dp0"

set "PY=python"
where python >nul 2>nul || set "PY=py"
where %PY% >nul 2>nul || (
  echo Python bulunamadi. https://www.python.org adresinden kurun ve tekrar deneyin.
  pause
  exit /b 1
)

%PY% -c "import paramiko" >nul 2>nul || (
  echo paramiko kurulu degil, kuruluyor...
  %PY% -m pip install -r requirements.txt
)

echo.
echo DEMO modu: ornek verilerle calisir, gercek bir sunucuya baglanmaz.
echo Panel: http://127.0.0.1:8787   ^|   Kapatmak icin Ctrl+C
echo.
%PY% demo.py
echo.
pause
