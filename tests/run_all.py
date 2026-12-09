"""Tüm testleri çalıştırır:  python tests/run_all.py"""
import os
import subprocess
import sys

KLASOR = os.path.dirname(os.path.abspath(__file__))
testler = sorted(f for f in os.listdir(KLASOR) if f.startswith("test_") and f.endswith(".py"))
basarisiz = []
for ad in testler:
    print(f"\n=== {ad} ===")
    sonuc = subprocess.run([sys.executable, "-I", os.path.join(KLASOR, ad)])
    if sonuc.returncode != 0:
        basarisiz.append(ad)
print("\n" + ("TÜM TESTLER GEÇTİ" if not basarisiz else "BAŞARISIZ: " + ", ".join(basarisiz)))
sys.exit(1 if basarisiz else 0)
