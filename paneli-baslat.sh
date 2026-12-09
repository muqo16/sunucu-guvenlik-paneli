#!/usr/bin/env sh
# Linux / macOS: paneli başlatır.  Kullanım:  sh paneli-baslat.sh        (demo için: sh paneli-baslat.sh demo)
cd "$(dirname "$0")" || exit 1
python3 -c "import paramiko" 2>/dev/null || python3 -m pip install --user -r requirements.txt
if [ "$1" = "demo" ]; then exec python3 demo.py; fi
exec python3 panel.py
