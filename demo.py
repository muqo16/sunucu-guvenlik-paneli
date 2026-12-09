#!/usr/bin/env python3
"""
Demo modu: gerçek bir sunucuya bağlanmadan paneli örnek verilerle deneyin.

    python demo.py                    paneli demo verisiyle açar (http://127.0.0.1:8787)
    python demo.py --rapor cikti.html sadece örnek raporu bir HTML dosyasına yazar

Ağ bağlantısı KURULMAZ. Bütün adresler belgeleme için ayrılmış örnek bloklardandır
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24); gerçek bir IP değildir. "Engelle" düğmesi
bellekteki sahte bir güvenlik duvarını değiştirir, hiçbir yere dokunmaz.
"""
import argparse
import datetime as dt
import ipaddress
import os
import random
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guvenlik_duvari as duvar  # noqa: E402
import panel  # noqa: E402
import rapor  # noqa: E402

ISTEMCI_IP = "198.51.100.7"    # "sizin" bağlantı IP'niz (demo)
YENI_IP = "198.51.100.23"      # IP'niz değişmiş gibi: aynı anahtar, yeni IP
YABANCI_IP = "203.0.113.45"    # tanınmayan anahtarla root girişi (alarm örneği)
BILINEN_FP = "SHA256:DemoAnahtarOrnek000000000000000000000000000"
YABANCI_FP = "SHA256:YabanciAnahtarOrnek00000000000000000000000000"
SUNUCU = "203.0.113.10"
TEST_AGLARI = [ipaddress.ip_network(a) for a in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def demo_ip_dogrula(deger):
    """Demoda yalnızca belgeleme (örnek) adresleri kabul edilir; gerçek IP'ler asla."""
    try:
        ip = ipaddress.ip_address(str(deger).strip())
    except ValueError:
        return None
    if any(ip.version == ag.version and ip in ag for ag in TEST_AGLARI):
        return str(ip)
    return None


class DemoDuvar:
    """Bellekte çalışan sahte ufw: sıra, etkili/etkisiz engel ve açık bağlantılar."""

    def __init__(self):
        def kural(hedef, eylem, kaynak, yorum, v6=False):
            return {"hedef": hedef, "eylem": eylem, "yon": "IN", "kaynak": kaynak, "yorum": yorum, "v6": v6}
        self.kurallar = [
            kural("Anywhere", "DENY", "203.0.113.80", "demo: etkili engel"),
            kural("22/tcp", "ALLOW", "Anywhere", "SSH"),
            kural("80/tcp", "ALLOW", "Anywhere", "HTTP"),
            kural("443/tcp", "ALLOW", "Anywhere", "HTTPS"),
            # SSH iznininden SONRA: yazılı ama ETKİSİZ (gerçek hayatta sık yapılan hata)
            kural("Anywhere", "DENY", "192.0.2.14", "demo: sırası yanlış"),
            kural("22/tcp (v6)", "ALLOW", "Anywhere (v6)", "SSH", True),
            kural("80/tcp (v6)", "ALLOW", "Anywhere (v6)", "HTTP", True),
            kural("443/tcp (v6)", "ALLOW", "Anywhere (v6)", "HTTPS", True),
        ]
        self.baglantilar = {YABANCI_IP: 1}   # tanınmayan IP'nin açık bir bağlantısı var

    def ufw_metni(self) -> str:
        satirlar = ["Status: active", "", "     To                         Action      From",
                    "     --                         ------      ----"]
        for n, k in enumerate(self.kurallar, 1):
            eylem = f"{k['eylem']} {k['yon']}"
            satirlar.append(f"[{n:2d}] {k['hedef']:<27}{eylem:<12}{k['kaynak']:<27}# {k['yorum']}")
        return "\n".join(satirlar) + "\n"

    def kernel_metni(self) -> str:
        v4, v6 = ["-N ufw-user-input"], ["-N ufw6-user-input"]
        for k in self.kurallar:
            liste, zincir, maske = (v6, "ufw6-user-input", "/128") if k["v6"] else (v4, "ufw-user-input", "/32")
            if k["eylem"] == "DENY":
                liste.append(f"-A {zincir} -s {k['kaynak']}{maske} -j DROP")
            else:
                liste.append(f"-A {zincir} -p tcp -m tcp --dport {k['hedef'].split('/')[0]} -j ACCEPT")
        return "\n".join(v4 + v6) + "\n"

    def _ilk_izin(self, v6: bool):
        return next((i for i, k in enumerate(self.kurallar) if k["eylem"] == "ALLOW" and k["v6"] == v6), None)

    def engelle(self, ip: str) -> str:
        """Gerçek betiğin yaptığını taklit eder: etkiliyse ZATEN; değilse eski kuralı silip en başa ekler."""
        v6 = ":" in ip
        if ip == ISTEMCI_IP:
            return "ATLANDI"
        mevcut = [i for i, k in enumerate(self.kurallar) if k["eylem"] == "DENY" and k["v6"] == v6 and k["kaynak"] == ip]
        izin = self._ilk_izin(v6)
        if mevcut and (izin is None or mevcut[0] < izin):
            return "ZATEN"
        if mevcut:
            del self.kurallar[mevcut[0]]
        yeni = {"hedef": "Anywhere (v6)" if v6 else "Anywhere", "eylem": "DENY", "yon": "IN", "kaynak": ip,
                "yorum": "panel-engel-demo", "v6": v6}
        if v6:
            konum = next((i for i, k in enumerate(self.kurallar) if k["v6"]), len(self.kurallar))
        else:
            konum = 0
        self.kurallar.insert(konum, yeni)
        return "ENGELLENDI"

    def betik_calistir(self, betik: str) -> str:
        """Gerçek bash betiğinin çıktısını üretir (aynı biçim: panel aynı ayrıştırıcıyı kullanır)."""
        m = re.search(r"for ip in ([^;\n]+?); do", betik)
        ipler = m.group(1).split() if m else []
        engel = "ufw insert" in betik
        satirlar = []
        for ip in ipler:
            if engel:
                sonuc = self.engelle(ip)
                satirlar.append(f"{sonuc} {ip}" + (" kendi-ip" if sonuc == "ATLANDI" else ""))
                if sonuc == "ATLANDI":
                    continue
                once = self.baglantilar.pop(ip, 0)       # engellenen IP'nin açık bağlantıları kesilir
                satirlar.append(f"BAGLANTI {ip} {once} 0")
            else:
                n = self.baglantilar.get(ip, 0)
                satirlar.append(f"BAGLANTI {ip} {n} {n}")
        satirlar += ["#DURUM", self.ufw_metni().rstrip("\n"), "#KERNEL", self.kernel_metni().rstrip("\n")]
        return "\n".join(satirlar) + "\n"


DUVAR = DemoDuvar()


def _zaman(t: dt.datetime) -> str:
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S}"


def ham_cikti() -> str:
    """Sunucudan gelmiş gibi örnek ham veri (tarama betiğiyle aynı bölüm biçimi)."""
    rnd = random.Random(7)
    simdi = dt.datetime.now().replace(microsecond=0)
    auth = []

    def olay(t, metin):
        auth.append((t, f"{_zaman(t)} sunucu sshd[{rnd.randint(1000, 60000)}]: {metin}"))

    def rastgele_an(gun_geri_max, gun_geri_min=0):
        return simdi - dt.timedelta(seconds=rnd.randint(int(gun_geri_min * 86400), int(gun_geri_max * 86400)))

    olay(simdi - dt.timedelta(days=7.3), f"Accepted publickey for root from {ISTEMCI_IP} port 40000 ssh2: ED25519 {BILINEN_FP}")
    for _ in range(46):   # kendi girişleriniz (bilinen IP)
        olay(rastgele_an(6.5), f"Accepted publickey for root from {ISTEMCI_IP} port {rnd.randint(30000, 60000)} ssh2: ED25519 {BILINEN_FP}")
    for _ in range(14):   # IP'niz değişti: yeni IP, aynı anahtar
        olay(rastgele_an(3, 0.2), f"Accepted publickey for root from {YENI_IP} port {rnd.randint(30000, 60000)} ssh2: ED25519 {BILINEN_FP}")
    for _ in range(3):    # tanınmayan IP, tanınmayan anahtar: alarm
        olay(rastgele_an(1.5, 0.3), f"Accepted publickey for root from {YABANCI_IP} port {rnd.randint(30000, 60000)} ssh2: ED25519 {YABANCI_FP}")
    kullanicilar = ["admin", "ubuntu", "test", "oracle", "git", "postgres", "user", "ftpuser", "deploy", "pi"]
    for ip, adet in ((("203.0.113.80", 128), ("203.0.113.81", 66), ("192.0.2.14", 34), ("192.0.2.99", 23), ("198.51.100.200", 9))):
        for _ in range(adet):
            t = rastgele_an(6)
            if rnd.random() < 0.8:
                olay(t, f"Invalid user {rnd.choice(kullanicilar)} from {ip} port {rnd.randint(30000, 60000)}")
            else:
                olay(t, f"Failed password for root from {ip} port {rnd.randint(30000, 60000)} ssh2")
    auth.sort(key=lambda x: x[0])
    auth_metni = "\n".join(s for _, s in auth)

    nginx = []
    yollar = [("198.51.100.7", '"GET', "/", "200"), ("198.51.100.7", '"POST', "/api/giris", "200"),
              ("203.0.113.80", '"GET', "/.env", "404"), ("203.0.113.80", '"GET', "/wp-login.php", "404"),
              ("203.0.113.81", '"GET', "/phpmyadmin/index.php", "404"), ("192.0.2.99", '"GET', "/.git/config", "404")]
    for _ in range(180):
        ip, metot, yol, kod = rnd.choice(yollar)
        nginx.append(f"{ip}|[{simdi:%d/%b/%Y:%H:%M:%S}|{metot}|{yol}|{kod}")

    bolumler = {
        "NOW": f"{simdi:%Y-%m-%d %H:%M:%S}",
        "ISTEMCI": ISTEMCI_IP,
        "AUTH": auth_metni,
        "WHO": f"root     pts/0        {simdi:%Y-%m-%d %H:%M} ({ISTEMCI_IP})",
        "LAST": f"root     pts/0        {ISTEMCI_IP}   {simdi:%a %b %d %H:%M:%S %Y}   still logged in",
        "ESTAB": (f'0 0 {SUNUCU}:22 {ISTEMCI_IP}:51234 users:(("sshd",pid=2201,fd=4))\n'
                  f'0 0 {SUNUCU}:22 {YABANCI_IP}:44872 users:(("sshd",pid=2290,fd=4))'),
        "LISTEN": ('0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=801,fd=3))\n'
                   '0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=912,fd=6))\n'
                   '0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=912,fd=7))'),
        "UFW": DUVAR.ufw_metni(),
        "F2B": ("Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t0\n|  |- Total failed:\t214\n"
                "`- Actions\n   |- Currently banned:\t2\n   |- Total banned:\t17\n   `- Banned IP list:\t203.0.113.81 192.0.2.99"),
        "SSHD": "port 22\npermitrootlogin without-password\npubkeyauthentication yes\npasswordauthentication no\npermitemptypasswords no",
        "KEYS": f"FILE /root/.ssh/authorized_keys\n256 {BILINEN_FP} demo-anahtar (ED25519)",
        "PS": ("  PID USER           STARTED %CPU %MEM CMD\n"
               "  801 root     Mon Dec  1 08:00:11 2026  0.1  0.2 /usr/sbin/sshd -D\n"
               "  912 www-data Mon Dec  1 08:00:15 2026  0.3  0.6 nginx: worker process\n"
               " 1450 postgres Mon Dec  1 08:00:20 2026  0.2  1.9 postgres: checkpointer"),
        "CRON": "[root] 0 3 * * * /usr/local/bin/yedek.sh\ncron.d: certbot",
        "NGINX": "FILE /var/log/nginx/ornek.com.access.log\n" + "\n".join(nginx),
        "CHANGED": "/etc/nginx/sites-available/ornek.com\n/var/www/ornek.com/index.php\n/root/notlar.txt",
        "HOST": " 14:05:11 up 39 days,  6:12,  1 user,  load average: 0.12, 0.09, 0.07\n/dev/vda1        40G   17G   21G  45% /",
    }
    return "".join(f"#BEGIN {ad}\n{icerik}\n#END {ad}\n" for ad, icerik in bolumler.items())


def sahte_paramiko(host, port, kullanici, anahtar="", parola=""):
    return ham_cikti()


def sahte_betik(host, port, kullanici, betik, anahtar="", parola=""):
    return DUVAR.betik_calistir(betik), 0


def demo_kur():
    """Panel ve modülleri demo verisine bağlar. Hiçbir ağ bağlantısı kurulmaz."""
    panel.DEMO = True
    duvar.ip_dogrula = demo_ip_dogrula
    rapor.uzak_paramiko = sahte_paramiko
    rapor.uzak_betik = sahte_betik
    rapor.bilinen_ipler = lambda: {ISTEMCI_IP}
    rapor.bilinen_anahtarlar = lambda: {BILINEN_FP}
    panel.RAPOR_KLASORU = os.path.join(tempfile.gettempdir(), "guvenlik-paneli-demo")


def main():
    ap = argparse.ArgumentParser(description="Sunucu Güvenlik Paneli demo modu")
    ap.add_argument("--rapor", metavar="DOSYA.html", help="Paneli açmadan sadece örnek raporu bu dosyaya yazar")
    args = ap.parse_args()
    demo_kur()
    if args.rapor:
        veri = rapor.veri_hazirla(ham_cikti(), SUNUCU, 7, rapor.bilinen_ipler())
        with open(args.rapor, "w", encoding="utf-8") as f:
            f.write(rapor.html_uret(veri))
        print(f"Örnek rapor yazıldı: {args.rapor}")
        return
    panel.main()


if __name__ == "__main__":
    main()
