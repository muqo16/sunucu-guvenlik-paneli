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

# ---- journald (short-iso) + sshd-session + auth_kaynak ----
JOURNAL_LOG = """\
2026-12-08T10:00:00+0300 vps sshd-session[101]: Accepted publickey for root from 11.11.11.11 port 50001 ssh2: ED25519 SHA256:JKEY
2026-12-08T10:05:00+0300 vps sshd[102]: Invalid user deploy from 12.12.12.12 port 50002
2026-12-08T10:05:01+0300 vps sshd[102]: Failed password for invalid user deploy from 12.12.12.12 port 50002 ssh2
2026-12-08T10:06:00+0300 vps sshd-session[103]: Failed password for root from 13.13.13.13 port 50003 ssh2
"""
gj, bj, gej, kuj, enj = rapor.auth_analizi(JOURNAL_LOG, 7, simdi)
assert len(gj) == 1 and gj[0]["ip"] == "11.11.11.11" and gj[0]["anahtar"] == "ED25519 SHA256:JKEY", gj
assert gej["12.12.12.12"] == 1 and "12.12.12.12" not in bj, (gej, bj)
assert bj["13.13.13.13"] == 1, bj
assert enj == dt.datetime(2026, 12, 8, 10, 0, 0), enj

ham_j = (
    "#BEGIN NOW\n2026-12-09 12:00:00\n#END NOW\n"
    "#BEGIN AUTH\n" + JOURNAL_LOG + "#END AUTH\n"
    "#BEGIN AUTH_KAYNAK\njournald\n#END AUTH_KAYNAK\n"
)
vj = rapor.veri_hazirla(ham_j, "minimal-debian", 7, set())
assert vj["auth_kaynak"] == "journald", vj["auth_kaynak"]
assert "(journald)" in rapor.html_uret(vj)
vj_bos = rapor.veri_hazirla("#BEGIN NOW\n2026-12-09 12:00:00\n#END NOW\n#BEGIN AUTH\n#END AUTH\n#BEGIN AUTH_KAYNAK\n\n#END AUTH_KAYNAK\n", "bos", 7, set())
assert vj_bos["auth_kaynak"] == "okunamadı", vj_bos["auth_kaynak"]
print("journald + sshd-session + auth_kaynak OK")

# ---- Bash betik testleri: auth.log.*.gz, auth.log.1, auth.log ve journalctl yedegi ----
import gzip
import shutil
import subprocess

bash = shutil.which("bash")
if bash is None and os.name == "nt":
    for aday in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files (x86)\Git\bin\bash.exe"):
        if os.path.exists(aday):
            bash = aday
            break

if bash is None:
    print("UYARI: bash bulunamadi; auth.log.gz / journalctl betik testleri atlandi")
    sys.exit(0)


def _bash_calistir(betik: str, env_ek: dict = None) -> str:
    env = os.environ.copy()
    if env_ek:
        env.update(env_ek)
    r = subprocess.run([bash, "-s"], input=betik.replace("\r\n", "\n").encode("utf-8"),
                       capture_output=True, env=env, timeout=30)
    assert r.returncode == 0, f"bash cikis={r.returncode}\nstderr={r.stderr.decode('utf-8', 'replace')}"
    return r.stdout.decode("utf-8", "replace")


with tempfile.TemporaryDirectory() as tmp:
    # 1) auth.log.10.gz, auth.log.2.gz, auth.log.1, auth.log (kronolojik sira + CRON filtre + journalctl cagrilmamali)
    with gzip.open(os.path.join(tmp, "auth.log.10.gz"), "wt", encoding="utf-8") as f:
        f.write("Dec  3 08:00:00 h sshd[10]: Failed password for root from 203.0.113.10 port 1 ssh2\n")
        f.write("Dec  3 08:01:00 h CRON[99]: pam_unix(cron:session): session opened\n")
    with gzip.open(os.path.join(tmp, "auth.log.2.gz"), "wt", encoding="utf-8") as f:
        f.write("Dec  5 09:00:00 h sshd[20]: Failed password for root from 203.0.113.20 port 2 ssh2\n")
    with open(os.path.join(tmp, "auth.log.1"), "w", encoding="utf-8", newline="\n") as f:
        f.write("Dec  7 10:00:00 h sshd[30]: Invalid user admin from 203.0.113.30 port 3\n")
    with open(os.path.join(tmp, "auth.log"), "w", encoding="utf-8", newline="\n") as f:
        f.write("Dec  9 11:00:00 h sshd[40]: Accepted publickey for root from 203.0.113.40 port 4 ssh2: ED25519 SHA256:GZOK\n")

    sahte_jctl = 'journalctl() { echo "2026-12-09T11:30:00+0300 h sshd[999]: Failed password for root from 198.51.100.99 port 9 ssh2"; }\n'
    cikti = _bash_calistir(sahte_jctl + rapor.AUTH_OKU_BETIK, {"AUTH_LOG_DIR": tmp})
    bol = rapor.bolumleri_ayir(cikti)
    satirlar = [s for s in bol["AUTH"].splitlines() if s.strip()]
    assert len(satirlar) == 4, satirlar
    assert "203.0.113.10" in satirlar[0] and "203.0.113.20" in satirlar[1], satirlar   # 10.gz, 2.gz'den once (eski -> yeni)
    assert "203.0.113.30" in satirlar[2] and "203.0.113.40" in satirlar[3], satirlar
    assert "CRON" not in bol["AUTH"]
    assert "198.51.100.99" not in bol["AUTH"]                                         # cift sayim olmamali
    assert bol["AUTH_KAYNAK"].strip() == "auth.log + arşiv", bol["AUTH_KAYNAK"]

    v_gz = rapor.veri_hazirla("#BEGIN NOW\n2026-12-09 12:00:00\n#END NOW\n" + cikti, "h", 7, set())
    assert v_gz["auth_kaynak"] == "auth.log + arşiv"
    assert v_gz["ip_basarisiz"] == {"203.0.113.10": 1, "203.0.113.20": 1, "203.0.113.30": 1}, v_gz["ip_basarisiz"]
    assert len(v_gz["giris"]) == 1 and v_gz["giris"][0]["ip"] == "203.0.113.40"
    print("bash auth.log + auth.log.1 + auth.log.*.gz OK")

with tempfile.TemporaryDirectory() as tmp_duz:
    # 2) Yalnizca auth.log (arsiv yok)
    with open(os.path.join(tmp_duz, "auth.log"), "w", encoding="utf-8", newline="\n") as f:
        f.write("Dec  9 11:00:00 h sshd[40]: Failed password for root from 203.0.113.50 port 5 ssh2\n")
    cikti_duz = _bash_calistir(rapor.AUTH_OKU_BETIK, {"AUTH_LOG_DIR": tmp_duz})
    bol_duz = rapor.bolumleri_ayir(cikti_duz)
    assert bol_duz["AUTH_KAYNAK"].strip() == "auth.log", bol_duz["AUTH_KAYNAK"]
    assert "203.0.113.50" in bol_duz["AUTH"]
    print("bash auth.log (arsivsiz) OK")

with tempfile.TemporaryDirectory() as tmp_bos:
    # 3) Minimal kurulum (auth.log yok) -> journalctl yedegi
    sahte_jctl_ok = r'''
journalctl() {
  case "$*" in
    *"-u ssh"*"-u sshd"*"-o short-iso"*)
      echo "2026-12-08T14:00:00+0300 minimal systemd[1]: Started OpenBSD Secure Shell server."
      echo "2026-12-08T14:05:00+0300 minimal sshd-session[55]: Accepted publickey for root from 198.51.100.55 port 55 ssh2: ED25519 SHA256:MINIMAL"
      echo "2026-12-08T14:06:00+0300 minimal sshd[56]: Failed password for root from 203.0.113.77 port 56 ssh2"
      ;;
  esac
}
'''
    cikti_j = _bash_calistir(sahte_jctl_ok + rapor.AUTH_OKU_BETIK, {"AUTH_LOG_DIR": tmp_bos})
    bol_j = rapor.bolumleri_ayir(cikti_j)
    assert bol_j["AUTH_KAYNAK"].strip() == "journald", bol_j["AUTH_KAYNAK"]
    assert "systemd[1]" not in bol_j["AUTH"]
    v_j = rapor.veri_hazirla("#BEGIN NOW\n2026-12-09 12:00:00\n#END NOW\n" + cikti_j, "minimal", 7, set())
    assert v_j["auth_kaynak"] == "journald"
    assert len(v_j["giris"]) == 1 and v_j["giris"][0]["ip"] == "198.51.100.55"
    assert v_j["ip_basarisiz"] == {"203.0.113.77": 1}, v_j["ip_basarisiz"]
    print("bash journalctl yedegi OK")

    # 4) Ne auth.log ne journalctl ciktisi var
    cikti_yok = _bash_calistir("journalctl() { return 0; }\n" + rapor.AUTH_OKU_BETIK, {"AUTH_LOG_DIR": tmp_bos})
    v_yok = rapor.veri_hazirla("#BEGIN NOW\n2026-12-09 12:00:00\n#END NOW\n" + cikti_yok, "bos", 7, set())
    assert v_yok["auth_kaynak"] == "okunamadı" and v_yok["kapsam_eksik"] is True
    print("bash log yok durumu OK")
