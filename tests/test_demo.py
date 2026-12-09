"""Demo verisiyle uçtan uca test: tarama, engel durumu, engelleme, bağlantı kesme, dışa aktarma ve HTTP güvenliği.

Ağ bağlantısı kurulmaz; gerçek bir sunucu gerekmez.
"""
import json
import os
import socket
import sys
import threading
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import demo  # noqa: E402
import panel  # noqa: E402

demo.demo_kur()
B = {"host": "203.0.113.10", "port": 22, "kullanici": "root", "yontem": "anahtar",
     "anahtar": "~/.ssh/id_ed25519", "gun": 7}

# ---- Tarama ve engel adayları ----
r = panel.tara(B)
assert r["ok"], r
aday = {a["ip"]: a for a in r["adaylar"]}
assert "203.0.113.45" in aday and "ROOT" in aday["203.0.113.45"]["neden"]          # tanınmayan anahtarla root girişi
assert "198.51.100.23" not in aday and "198.51.100.7" not in aday                   # sizin anahtarınız / bilinen IP aday değil
assert {"203.0.113.80", "203.0.113.81", "192.0.2.14", "192.0.2.99"} <= set(aday)    # kaba kuvvet
assert "198.51.100.200" not in aday                                                 # eşiğin (20 deneme) altında
print("tarama + adaylar OK")

# ---- Engel durumu (ufw + çekirdek) ----
IPLER = ["203.0.113.45", "203.0.113.80", "203.0.113.81", "192.0.2.14"]
d = panel.durum_sorgula({**B, "ipler": IPLER})["durum"]
assert d["203.0.113.80"]["durum"] == "etkili"
assert d["192.0.2.14"]["durum"] == "etkisiz"          # SSH izninden SONRA: yazılı ama çalışmıyor
assert d["203.0.113.81"]["durum"] == "yok"
assert d["203.0.113.45"]["durum"] == "yok" and d["203.0.113.45"]["baglanti"] == 1
print("durum kontrolü OK")

# ---- Doğrulama kuralları ----
assert panel.durum_sorgula({**B, "ipler": ["8.8.8.8"]})["ok"] is False       # demoda gerçek IP kabul edilmez
assert panel.engelle({**B, "ipler": ["203.0.113.81"]})["ok"] is False        # onay kutusu yok
assert panel.engelle({**B, "ipler": ["203.0.113.81"], "onay": "true"})["ok"] is False   # onay string olamaz
assert panel.engelle({**B, "ipler": ["198.51.100.7"], "onay": True})["ok"] is False     # kendi IP'niz engellenmez
assert panel.durum_sorgula({**B, "ipler": []})["ok"] is False
assert panel.durum_sorgula({**B, "ipler": ["203.0.113.1; id"]})["ok"] is False
print("doğrulama kuralları OK")

# ---- Engelleme: sıra düzeltme, doğrulama, açık bağlantıyı kesme ----
r = panel.engelle({**B, "ipler": IPLER, "onay": True})
assert r["ok"], r
sonuc = {o["ip"]: o["sonuc"] for o in r["olaylar"]}
assert sonuc == {"203.0.113.45": "ENGELLENDI", "203.0.113.80": "ZATEN",
                 "203.0.113.81": "ENGELLENDI", "192.0.2.14": "ENGELLENDI"}, sonuc
assert all(o["dogrulandi"] for o in r["olaylar"]), r["olaylar"]
assert r["baglantilar"]["203.0.113.45"] == {"once": 1, "sonra": 0}                   # açık bağlantı kesildi
d = panel.durum_sorgula({**B, "ipler": IPLER})["durum"]
assert all(v["durum"] == "etkili" and v["kernel"] == "etkili" for v in d.values()), d
assert d["203.0.113.45"]["baglanti"] == 0
print("engelleme + sıra düzeltme + bağlantı kesme OK")

# ---- IPv6 ----
r = panel.engelle({**B, "ipler": ["2001:db8::bad"], "onay": True})
assert r["ok"] and r["olaylar"][0]["sonuc"] == "ENGELLENDI" and r["olaylar"][0]["dogrulandi"], r
v6 = panel.durum_sorgula({**B, "ipler": ["2001:db8::bad"]})["durum"]["2001:db8::bad"]
assert v6["durum"] == "etkili" and v6["kernel"] == "etkili", v6
print("IPv6 OK")

# ---- Dışa aktarma ----
for bicim in ("txt", "md"):
    e = panel.disa_aktar({"bicim": bicim})
    assert e["ok"] and "203.0.113.45" in e["icerik"] and e["ad"].endswith("." + bicim), e
assert panel.disa_aktar({"bicim": "exe"})["ok"] is False
print("dışa aktarma OK")

# ---- HTTP katmanı: token, Host başlığı, tek panel ----
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
panel.PORT = port
panel.GECERLI_HOST_BASLIKLARI = {f"127.0.0.1:{port}", f"localhost:{port}"}
sunucu = panel.TekSunucu(("127.0.0.1", port), panel.Isleyici)
threading.Thread(target=sunucu.serve_forever, daemon=True).start()


def http(yol, govde=None, token=None, host=None):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{yol}",
                               data=json.dumps(govde).encode() if govde is not None else None,
                               method="POST" if govde is not None else "GET")
    r.add_header("Host", host or f"127.0.0.1:{port}")
    if govde is not None:
        r.add_header("Content-Type", "application/json")
        if token:
            r.add_header("X-Token", token)
    try:
        with urllib.request.urlopen(r, timeout=20) as y:
            return y.status, y.read().decode()
    except urllib.error.HTTPError as h:
        return h.code, h.read().decode()


kod, sayfa = http("/")
assert kod == 200 and "DEMO MODU" in sayfa
assert http("/", host="evil.example")[0] == 403                          # DNS rebinding koruması
assert http("/api/durum", {}, token=None)[0] == 403                      # token yok
assert http("/api/durum", {}, token="yanlis")[0] == 403                  # yanlış token
assert http("/api/bilinmeyen", {}, token=panel.TOKEN)[0] == 404
try:
    panel.TekSunucu(("127.0.0.1", port), panel.Isleyici)
    raise SystemExit("İkinci panel aynı porta bağlanabildi")
except OSError:
    pass
sunucu.shutdown()
print("HTTP güvenliği OK")
print("TÜM DEMO TESTLERİ OK")
