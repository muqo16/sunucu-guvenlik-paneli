import os
import datetime as dt, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import rapor

simdi = dt.datetime(2026, 12, 9, 12, 0, 0)
LOG = """\
Dec  1 10:00:00 h sshd[1]: Accepted publickey for root from 1.1.1.1 port 1 ssh2: ED25519 SHA256:OLD
Dec  3 10:00:00 h sshd[2]: Accepted publickey for root from 2.2.2.2 port 2 ssh2: ED25519 SHA256:AAA
Dec  9 01:00:00 h sshd[3]: Accepted publickey for admin from 3.3.3.3 port 3 ssh2: ED25519 SHA256:BBB
Nov 30 23:00:00 h sshd[4]: Invalid user eski from 4.4.4.4 port 4
Dec  8 05:00:00 h sshd[5]: Invalid user test from 5.5.5.5 port 5
Dec  8 05:00:01 h sshd[5]: Failed password for invalid user test from 5.5.5.5 port 5 ssh2
Dec  8 06:00:00 h sshd[6]: Failed password for root from 6.6.6.6 port 6 ssh2
Dec  8 06:00:05 h sshd[6]: Failed password for root from 6.6.6.6 port 6 ssh2
2026-12-09T02:00:00.123456+03:00 h sshd[7]: Accepted publickey for root from 7.7.7.7 port 7 ssh2: ED25519 SHA256:ISO
Dec 31 23:00:00 h sshd[8]: Invalid user gelecek from 8.8.8.8 port 8
"""
g, b, ge, ku, en = rapor.auth_analizi(LOG, 7, simdi)
ips = [x["ip"] for x in g]
assert "1.1.1.1" not in ips, ips                      # 8 gunden eski
assert set(ips) == {"2.2.2.2", "3.3.3.3", "7.7.7.7"}, ips
assert "4.4.4.4" not in ge                            # aralik disi
assert ge["5.5.5.5"] == 1, ge                         # cift sayilmamali
assert "5.5.5.5" not in b, b
assert b["6.6.6.6"] == 2, b
assert ku["test"] == 1 and ku["root"] == 2, ku
assert ge.get("8.8.8.8") is None, ge                  # Dec 31 gelecek -> gecen yila atilir, aralik disi
assert en == dt.datetime(2025, 12, 31, 23, 0, 0), en   # yil dongusu: gelecek tarih gecen yila
siralı = sorted(g, key=lambda x: x["zaman"], reverse=True)
assert siralı[0]["ip"] == "3.3.3.3" or siralı[0]["ip"] == "7.7.7.7"
assert g[0]["zaman"] == "2026-12-03 10:00:00", g[0]
print("auth_analizi OK")

# Ay degisimi siralamasi (metin siralamasi hatasi olmamali)
LOG2 = ("Nov 30 22:00:00 h sshd[1]: Accepted publickey for root from 9.9.9.9 port 1 ssh2: ED25519 SHA256:X\n"
        "Dec  2 03:00:00 h sshd[2]: Accepted publickey for root from 10.10.10.10 port 1 ssh2: ED25519 SHA256:Y\n")
g2 = rapor.auth_analizi(LOG2, 30, simdi)[0]
s = sorted(g2, key=lambda x: x["zaman"], reverse=True)
assert s[0]["ip"] == "10.10.10.10", s
print("ay siralama OK")

# veri_hazirla + html (sunucu saati ve kapsam notu)
ham = "#BEGIN NOW\n2026-12-09 12:00:00\n#END NOW\n#BEGIN AUTH\n" + LOG + "#END AUTH\n"
v = rapor.veri_hazirla(ham, "h", 7, {"3.3.3.3"})
assert v["zaman"] == "2026-12-09 12:00"
assert v["kapsam_eksik"] is False, v["log_baslangic"]
v2 = rapor.veri_hazirla("#BEGIN NOW\n2026-12-09 12:00:00\n#END NOW\n#BEGIN AUTH\nDec  8 06:00:00 h sshd[6]: Failed password for root from 6.6.6.6 port 6 ssh2\n#END AUTH\n", "h", 7, set())
assert v2["kapsam_eksik"] is True
html = rapor.html_uret(v2)
assert "yalnızca 2026-12-08" in html, "kapsam notu yok"
html = rapor.html_uret(v)
assert "TANINMAYAN IP ve anahtar" in html
print("veri_hazirla + html OK")

# giris_sinifi
g1 = {"ip": "9.9.9.9", "anahtar": "ED25519 SHA256:DemoAnahtarA"}
g2 = {"ip": "9.9.9.9", "anahtar": "ED25519 SHA256:YABANCI"}
g3 = {"ip": "9.9.9.9", "anahtar": "-"}
g4 = {"ip": "1.1.1.1", "anahtar": "ED25519 SHA256:YABANCI"}
import tempfile
gecici = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
gecici.write("# yorum\nSHA256:DemoAnahtarA\nSHA256:DemoAnahtarB\n")
gecici.close()
rapor.BILINEN_ANAHTAR_DOSYASI = gecici.name
ka = rapor.bilinen_anahtarlar()
assert ka == {"SHA256:DemoAnahtarA", "SHA256:DemoAnahtarB"}, ka
os.unlink(gecici.name)
assert rapor.giris_sinifi(g1, {"1.1.1.1"}, ka) == "yeni_ip"
assert rapor.giris_sinifi(g2, {"1.1.1.1"}, ka) == "taninmayan"
assert rapor.giris_sinifi(g3, {"1.1.1.1"}, ka) == "taninmayan"   # parola girisi
assert rapor.giris_sinifi(g4, {"1.1.1.1"}, ka) == "taninan"
print("giris_sinifi OK")
