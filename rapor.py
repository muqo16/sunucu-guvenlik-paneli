"""
Sunucu güvenlik raporu - veri toplama ve HTML üretimi (SALT OKUNUR).

Uzak sunucuya sadece okuma komutları gönderir (log, ufw, fail2ban, ss, ps, cron,
nginx log özetleri). Hiçbir dosyayı veya ayarı değiştirmez.

Bu modül panel.py tarafından kullanılır. Doğrudan çalıştırmak için:
    python panel.py
"""
import datetime as dt
import html
import os
import re
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
BILINEN_IP_DOSYASI = os.path.join(HERE, "bilinen-ip.txt")

# ---- Uzak tarafta çalışacak SADECE OKUMA komutları ----------------------------
AUTH_OKU_BETIK = r"""
_auth_dir="${AUTH_LOG_DIR:-/var/log}"
_auth_kaynak=""
_auth_gz=$(ls -1 "$_auth_dir"/auth.log.*.gz 2>/dev/null | sort -Vr)
echo '#BEGIN AUTH'
{
  if [ -n "$_auth_gz" ]; then
    while IFS= read -r _f; do
      [ -f "$_f" ] && gzip -dc "$_f" 2>/dev/null
    done <<< "$_auth_gz"
  fi
  for _f in "$_auth_dir"/auth.log.1 "$_auth_dir"/auth.log; do
    [ -f "$_f" ] && cat "$_f" 2>/dev/null
  done
} | grep -a sshd | tail -n 300000
if [ "${PIPESTATUS[1]}" -eq 0 ]; then
  if [ -n "$_auth_gz" ]; then
    _auth_kaynak="auth.log + arşiv"
  else
    _auth_kaynak="auth.log"
  fi
elif command -v journalctl >/dev/null 2>&1; then
  journalctl -u ssh -u sshd --no-pager -o short-iso --since "31 days ago" 2>/dev/null | grep -a sshd | tail -n 300000
  if [ "${PIPESTATUS[1]}" -eq 0 ]; then
    _auth_kaynak="journald"
  fi
fi
echo '#END AUTH'
echo '#BEGIN AUTH_KAYNAK'; echo "$_auth_kaynak"; echo '#END AUTH_KAYNAK'
""".strip()

REMOTE_SCRIPT = (
    r"""
echo '#BEGIN NOW'; date '+%Y-%m-%d %H:%M:%S'; echo '#END NOW'
echo '#BEGIN ISTEMCI'; echo "${SSH_CLIENT%% *}"; echo '#END ISTEMCI'
"""
    + AUTH_OKU_BETIK
    + r"""
echo '#BEGIN WHO'; who -a 2>/dev/null; echo '#END WHO'
echo '#BEGIN LAST'; last -n 40 -F 2>/dev/null | grep -v '^reboot' | head -40; echo '#END LAST'
echo '#BEGIN ESTAB'; ss -tnpH state established 2>/dev/null; echo '#END ESTAB'
echo '#BEGIN LISTEN'; ss -ltnpH 2>/dev/null; echo '#END LISTEN'
echo '#BEGIN UFW'; ufw status numbered 2>/dev/null; echo '#END UFW'
echo '#BEGIN F2B'; fail2ban-client status sshd 2>/dev/null; echo '#END F2B'
echo '#BEGIN SSHD'; sshd -T 2>/dev/null | grep -E '^(passwordauthentication|permitrootlogin|pubkeyauthentication|port|permitemptypasswords) '; echo '#END SSHD'
echo '#BEGIN KEYS'
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -f "$f" ] && { echo "FILE $f"; ssh-keygen -lf "$f" 2>/dev/null; }
done
echo '#END KEYS'
echo '#BEGIN PS'; ps -eo pid,user:14,lstart,pcpu,pmem,cmd --sort=-pcpu 2>/dev/null | head -30; echo '#END PS'
echo '#BEGIN CRON'
for u in $(cut -f1 -d: /etc/passwd); do c=$(crontab -l -u "$u" 2>/dev/null | grep -v '^#' | grep -v '^$'); [ -n "$c" ] && echo "[$u] $c"; done
ls /etc/cron.d 2>/dev/null | sed 's/^/cron.d: /'
echo '#END CRON'
echo '#BEGIN NGINX'
for f in /var/log/nginx/*access.log; do
  [ -f "$f" ] && { echo "FILE $f"; tail -n 60000 "$f" | awk '{print $1"|"$4"|"$6"|"$7"|"$9}' ; }
done
echo '#END NGINX'
echo '#BEGIN CHANGED'
find /root /var/www /etc/nginx /etc/cron.d -xdev -type f -newermt '-7 days' 2>/dev/null \
  | grep -v -E '/(node_modules|\.git|cache|logs?|storage/framework)/' | head -200
echo '#END CHANGED'
echo '#BEGIN HOST'; uptime; df -h / | tail -1; echo '#END HOST'
"""
)


def betik_baytlari() -> bytes:
    """Betik Linux satir sonlariyla bayt olarak gonderilir (Windows'ta CRLF bozulmasin)."""
    return REMOTE_SCRIPT.replace("\r\n", "\n").encode("utf-8")


# ---- Bağlantı -------------------------------------------------------------------
def uzak_paramiko(host: str, port: int, kullanici: str, anahtar: str = "", parola: str = "") -> str:
    """Paramiko ile baglanir ve salt okunur tarama betigini calistirir."""
    istemci = _baglan(host, port, kullanici, anahtar, parola)
    try:
        stdin, stdout, stderr = istemci.exec_command("bash -s", timeout=300)
        stdin.write(betik_baytlari())
        stdin.channel.shutdown_write()
        return stdout.read().decode("utf-8", "replace")
    finally:
        istemci.close()


def uzak_betik(host: str, port: int, kullanici: str, betik: str, anahtar: str = "", parola: str = ""):
    """Verilen bash betigini stdin uzerinden calistirir, (cikti, cikis_kodu) doner.

    Betik, cagiran tarafindan dogrulanmis degerlerle olusturulmus olmali.
    """
    istemci = _baglan(host, port, kullanici, anahtar, parola)
    try:
        stdin, stdout, stderr = istemci.exec_command("bash -s", timeout=120)
        stdin.write(betik.replace("\r\n", "\n").encode("utf-8"))
        stdin.channel.shutdown_write()
        cikti = stdout.read().decode("utf-8", "replace")
        kod = stdout.channel.recv_exit_status()
        return cikti, kod
    finally:
        istemci.close()


def _baglan(host: str, port: int, kullanici: str, anahtar: str = "", parola: str = ""):
    """Paramiko baglantisi. Anahtar veya parola kullanir. Parola sadece bellekte tutulur.

    Sunucu anahtari (host key) bilinen_hosts dosyalarinda yoksa baglanti reddedilir.
    """
    import paramiko

    istemci = paramiko.SSHClient()
    ev = os.path.expanduser("~")
    for dosya in (os.path.join(ev, ".ssh", "known_hosts"),):
        if os.path.exists(dosya):
            try:
                istemci.load_host_keys(dosya)
            except Exception:
                pass
    istemci.set_missing_host_key_policy(paramiko.RejectPolicy())

    baglanti = dict(hostname=host, port=port, username=kullanici, timeout=20,
                    banner_timeout=20, auth_timeout=20, allow_agent=False)
    if anahtar:
        baglanti.update(key_filename=anahtar, look_for_keys=False)
    else:
        baglanti.update(password=parola, look_for_keys=False)

    try:
        istemci.connect(**baglanti)
    except paramiko.ssh_exception.SSHException as hata:
        if "not found in known_hosts" in str(hata):
            raise RuntimeError("Sunucu anahtarı bilinen sunucular listesinde yok (known_hosts). "
                               "Güvenlik için bağlantı reddedildi.") from hata
        raise
    return istemci


# ---- Ayrıştırma -------------------------------------------------------------------
def bolumleri_ayir(metin: str) -> dict:
    bolumler = {}
    for m in re.finditer(r"#BEGIN (\w+)\n(.*?)#END \1", metin, re.S):
        bolumler[m.group(1)] = m.group(2)
    return bolumler


def _liste_oku(dosya: str) -> set:
    if not os.path.exists(dosya):
        return set()
    with open(dosya, encoding="utf-8") as f:
        return {s.strip() for s in f if s.strip() and not s.startswith("#")}


def bilinen_ipler() -> set:
    return _liste_oku(BILINEN_IP_DOSYASI)


BILINEN_ANAHTAR_DOSYASI = os.path.join(HERE, "bilinen-anahtar.txt")


def bilinen_anahtarlar() -> set:
    """Sizin kendi SSH anahtarlarınızın parmak izleri (SHA256:...)."""
    return _liste_oku(BILINEN_ANAHTAR_DOSYASI)


def giris_sinifi(giris: dict, bilinen_ip: set, bilinen_anahtar: set) -> str:
    """'taninan' (IP bilinen) | 'yeni_ip' (IP yeni ama anahtar sizin) | 'taninmayan' (ikisi de yabancı).

    Ev interneti gibi dinamik IP'lerde IP değişir ama anahtar aynı kalır; bu yüzden anahtar
    bilindiği sürece yeni IP'yi saldırı değil, 'dikkat' olarak ayrı gösteririz.
    """
    if giris["ip"] in bilinen_ip:
        return "taninan"
    if any(fp in giris["anahtar"] for fp in bilinen_anahtar):
        return "yeni_ip"
    return "taninmayan"


RE_ACCEPT = re.compile(
    r"sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port (\d+) ssh2(?:: (\S+ \S+))?"
)
RE_FAIL = re.compile(r"Failed (\S+) for (invalid user )?(\S+) from (\S+) port")
RE_INVALID = re.compile(r"Invalid user (\S*) from (\S+)")

AYLAR = {a: i for i, a in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
RE_KLASIK = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) ")
RE_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})")


def satir_zamani(satir: str, simdi: dt.datetime):
    """Log satırının zamanını döner. Klasik syslog ('Dec  6 01:18:52') yıl içermez, yıl çıkarılır."""
    m = RE_ISO.match(satir)
    if m:
        try:
            return dt.datetime(*(int(x) for x in m.groups()))
        except ValueError:
            return None
    m = RE_KLASIK.match(satir)
    if m and m.group(1) in AYLAR:
        try:
            t = dt.datetime(simdi.year, AYLAR[m.group(1)], int(m.group(2)),
                            int(m.group(3)), int(m.group(4)), int(m.group(5)))
        except ValueError:
            return None
        if t > simdi + dt.timedelta(days=1):  # yıl başında geçen yılın kayıtları
            try:
                t = t.replace(year=simdi.year - 1)
            except ValueError:
                return None
        return t
    return None


def auth_analizi(metin: str, gun: int = 7, simdi: dt.datetime = None):
    """SSH kayıtlarını analiz eder. Sadece son `gun` gün içindeki kayıtlar sayılır.

    Döner: (girişler, başarısız, geçersiz, kullanıcı_denemeleri, en_eski_kayıt)
    en_eski_kayıt: eldeki logun en eski zamanı (istenen aralığı kapsayıp kapsamadığını göstermek için).
    """
    simdi = simdi or dt.datetime.now()
    sinir = simdi - dt.timedelta(days=gun)
    girisler, basarisiz, gecersiz = [], Counter(), Counter()
    kullanici_denemeleri = Counter()
    en_eski = None
    for satir in metin.splitlines():
        t = satir_zamani(satir, simdi)
        if t is None:
            continue
        if en_eski is None or t < en_eski:
            en_eski = t
        if t < sinir:
            continue
        m = RE_ACCEPT.search(satir)
        if m:
            girisler.append({
                "zaman": t.strftime("%Y-%m-%d %H:%M:%S"), "yontem": m.group(1), "kullanici": m.group(2),
                "ip": m.group(3), "port": m.group(4), "anahtar": m.group(5) or "-",
            })
            continue
        m = RE_INVALID.search(satir)
        if m:
            gecersiz[m.group(2)] += 1
            kullanici_denemeleri[m.group(1) or "(boş)"] += 1
            continue
        m = RE_FAIL.search(satir)
        if m:
            # "Failed ... for invalid user" aynı denemenin 'Invalid user' satırında zaten sayıldı
            if not m.group(2):
                basarisiz[m.group(4)] += 1
                kullanici_denemeleri[m.group(3)] += 1
    return girisler, basarisiz, gecersiz, kullanici_denemeleri, en_eski


SUPHELI_YOL = re.compile(
    r"(\.env|\.git/|\.\./|/wp-|phpmyadmin|eval-stdin|shell|cmd\.php|passwd|\.php\?|\.asp|/etc/)",
    re.I,
)


def nginx_analizi(metin: str):
    dosyalar, mevcut = {}, None
    for satir in metin.splitlines():
        if satir.startswith("FILE "):
            mevcut = satir[5:].strip()
            dosyalar[mevcut] = []
        elif mevcut and "|" in satir:
            dosyalar[mevcut].append(satir.split("|"))
    sonuc = {}
    for dosya, kayitlar in dosyalar.items():
        ip_say, durum, post_say = Counter(), Counter(), Counter()
        supheli = []
        for k in kayitlar:
            if len(k) != 5:
                continue
            ip, _, metot, yol, kod = k
            ip_say[ip] += 1
            durum[kod] += 1
            if metot == '"POST' and kod.startswith("2"):
                post_say[ip] += 1
            if SUPHELI_YOL.search(yol) and len(supheli) < 40:
                supheli.append((ip, metot.strip('"'), yol[:120], kod))
        sonuc[dosya] = {
            "toplam": len(kayitlar), "ip": ip_say.most_common(12),
            "durum": durum.most_common(), "supheli": supheli, "post2xx": post_say.most_common(8),
        }
    return sonuc


def veri_hazirla(ham: str, host: str, gun: int, bilinen: set) -> dict:
    """Ham uzak cikti -> rapor verisi."""
    b = bolumleri_ayir(ham)
    # Sunucunun kendi saati esas alinir (log saatleri sunucu saatindedir)
    try:
        simdi = dt.datetime.strptime(b.get("NOW", "").strip(), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        simdi = dt.datetime.now()
    giris, basarisiz, gecersiz, kullanici_denemeleri, en_eski = auth_analizi(b.get("AUTH", ""), gun, simdi)
    kapsam_eksik = en_eski is None or en_eski > simdi - dt.timedelta(days=gun)
    auth_kaynak = b["AUTH_KAYNAK"].strip() or "okunamadı" if "AUTH_KAYNAK" in b else "auth.log"
    # Sunucuya şu an bağlandığınız IP sizindir; ilk kullanımda yanlış alarm çıkmasın diye otomatik "bilinen" sayılır.
    istemci = b.get("ISTEMCI", "").strip()
    bilinen = set(bilinen)
    if re.fullmatch(r"[0-9a-fA-F:.]{2,45}", istemci):
        bilinen.add(istemci)
    else:
        istemci = ""
    return {
        "istemci_ip": istemci,
        "zaman": simdi.strftime("%Y-%m-%d %H:%M"),
        "host": host,
        "gun": gun,
        "auth_kaynak": auth_kaynak,
        "log_baslangic": en_eski.strftime("%Y-%m-%d %H:%M") if en_eski else "",
        "kapsam_eksik": kapsam_eksik,
        "giris": giris,
        "basarisiz": basarisiz,
        "gecersiz": gecersiz,
        "ip_basarisiz": basarisiz + gecersiz,
        "kullanici_denemeleri": kullanici_denemeleri,
        "bilinen": bilinen,
        "bilinen_anahtar": bilinen_anahtarlar(),
        "anahtarlar": [s.strip() for s in b.get("KEYS", "").splitlines() if s.strip()],
        "sshd": [s.strip() for s in b.get("SSHD", "").splitlines() if s.strip()],
        "ufw": b.get("UFW", "").strip() or "Okunamadı",
        "f2b": b.get("F2B", "").strip() or "Okunamadı",
        "who": b.get("WHO", "").strip() or "Bağlı oturum yok",
        "last": b.get("LAST", "").strip() or "Okunamadı",
        "listen": b.get("LISTEN", "").strip() or "Okunamadı",
        "estab": b.get("ESTAB", "").strip() or "Yok",
        "ps": b.get("PS", "").strip() or "Okunamadı",
        "cron": b.get("CRON", "").strip() or "Yok",
        "nginx": nginx_analizi(b.get("NGINX", "")),
        "changed": b.get("CHANGED", "").strip() or "Değişen dosya yok",
        "sunucu_durum": b.get("HOST", "").strip() or "Okunamadı",
    }


# ---- HTML -------------------------------------------------------------------------
def e(x) -> str:
    return html.escape(str(x))


BOLUM_NAV = []


def tablo(basliklar, satirlar, bos="Kayıt yok"):
    if not satirlar:
        return f'<p class="bos">{e(bos)}</p>'
    th = "".join(f"<th>{e(b)}</th>" for b in basliklar)
    trs = []
    for satir in satirlar:
        cls = ""
        if isinstance(satir, tuple) and len(satir) == 2 and isinstance(satir[1], str) and satir[1].startswith("!"):
            cls = satir[1][1:]
            satir = satir[0]
        tds = "".join(f'<td title="{e(c)}">{e(c)}</td>' for c in satir)
        trs.append(f'<tr class="{cls}">{tds}</tr>')
    return (f'<div class="tablo-kap"><table><thead><tr>{th}</tr></thead>'
            f'<tbody>{"".join(trs)}</tbody></table></div>')


def bolum(baslik, aciklama, icerik):
    sid = f"b{len(BOLUM_NAV) + 1}"
    BOLUM_NAV.append((sid, baslik))
    filtre = ('<input class="filtre" type="search" placeholder="Bu bölümde ara…" '
              'oninput="filtrele(this)">') if "<table" in icerik else ""
    return f"""
<section id="{sid}">
  <div class="bolum-bas" onclick="this.parentElement.classList.toggle('kapali')">
    <h2>{e(baslik)}</h2><span class="ok">&#9662;</span>
  </div>
  <div class="govde">
    <p class="aciklama">{e(aciklama)}</p>
    {filtre}
    {icerik}
  </div>
</section>"""


def pre(metin: str) -> str:
    return f"<pre>{e(metin)}</pre>"


CSS = """
:root{
  --krem:#f6f0e4; --kart:#fffbf3; --cizgi:#e4d9c3; --metin:#3a3226; --soluk:#8a7d68;
  --baslik:#4a3c26; --vurgu:#a0673a; --baslik-zemin:#efe5d0;
  --kirmizi:#b03a2e; --kirmizi-zemin:#f7dcd6; --sari:#a8760f; --sari-zemin:#f8ecc8;
  --yesil:#3b7a4f; --yesil-zemin:#dcefe0;
}
*{box-sizing:border-box;}
body{font-family:"Segoe UI",system-ui,-apple-system,Arial,sans-serif;background:var(--krem);color:var(--metin);margin:0;line-height:1.5;
  background-image:radial-gradient(1200px 500px at 50% -200px,rgba(255,250,240,.9),transparent 70%);background-attachment:fixed;}
.yerlesim{display:grid;grid-template-columns:250px minmax(0,1fr);gap:24px;max-width:1400px;margin:0 auto;padding:28px 24px 48px;}
.yan{position:sticky;top:24px;align-self:start;background:var(--kart);border:1px solid var(--cizgi);border-radius:16px;padding:18px 16px;box-shadow:0 1px 2px rgba(74,60,38,.05);}
.marka{font-family:Georgia,"Times New Roman",serif;font-size:18px;font-weight:600;color:var(--baslik);}
.yan-alt{font-size:12px;color:var(--soluk);margin:2px 0 14px;word-break:break-all;}
.yan a{display:block;padding:7px 10px;border-radius:9px;color:var(--metin);text-decoration:none;font-size:13px;}
.yan a:hover{background:var(--baslik-zemin);color:var(--baslik);}
.ust-kart{background:var(--kart);border:1px solid var(--cizgi);border-radius:16px;padding:22px 24px;box-shadow:0 1px 2px rgba(74,60,38,.05);}
h1{margin:0 0 4px;font-family:Georgia,"Times New Roman",serif;font-size:28px;font-weight:600;color:var(--baslik);}
h2{font-family:Georgia,"Times New Roman",serif;font-size:18px;font-weight:600;margin:0;color:var(--baslik);}
.ust{color:var(--soluk);font-size:13px;margin:0 0 12px;}
.rozet{display:inline-block;padding:5px 12px;border-radius:999px;font-size:13px;margin:4px 8px 4px 0;font-weight:500;color:#fff;}
.r-kirmizi{background:var(--kirmizi);} .r-sari{background:var(--sari);} .r-yesil{background:var(--yesil);}
.kutu{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:16px;}
.kart{background:var(--krem);border:1px solid var(--cizgi);border-radius:12px;padding:14px 16px;}
.kart b{display:block;font-family:Georgia,serif;font-size:26px;font-weight:600;color:var(--baslik);}
.kart span{font-size:12.5px;color:var(--soluk);}
.kart.uyari b{color:var(--kirmizi);}
section{background:var(--kart);border:1px solid var(--cizgi);border-radius:16px;padding:0 22px 18px;margin:16px 0;box-shadow:0 1px 2px rgba(74,60,38,.05);scroll-margin-top:20px;}
.bolum-bas{display:flex;justify-content:space-between;align-items:center;cursor:pointer;user-select:none;padding:18px 0 4px;}
.ok{color:var(--soluk);transition:transform .2s;font-size:14px;}
section.kapali .govde{display:none;} section.kapali .ok{transform:rotate(-90deg);}
.aciklama{color:var(--soluk);font-size:13px;margin:4px 0 12px;max-width:860px;}
.filtre{width:100%;max-width:340px;margin:2px 0 12px;padding:8px 12px;border:1px solid var(--cizgi);border-radius:10px;background:#fffdf7;color:var(--metin);font:inherit;font-size:13px;}
.filtre:focus{outline:2px solid #e8d9b8;}
.tablo-kap{overflow-x:auto;border:1px solid var(--cizgi);border-radius:12px;}
table{width:100%;border-collapse:separate;border-spacing:0;font-size:13px;}
th{text-align:left;background:var(--baslik-zemin);color:var(--baslik);font-weight:600;padding:9px 12px;border-bottom:1px solid var(--cizgi);font-size:12.5px;white-space:nowrap;}
td{padding:7px 12px;border-bottom:1px solid #efe7d7;font-family:Consolas,"Cascadia Mono",monospace;font-size:12.5px;white-space:nowrap;max-width:260px;overflow:hidden;text-overflow:ellipsis;}
tr:last-child td{border-bottom:none;}
tr.kirmizi td{background:var(--kirmizi-zemin);color:var(--kirmizi);}
tr.sari td{background:var(--sari-zemin);color:#6e5208;}
tr.yesil td{background:var(--yesil-zemin);color:var(--yesil);}
.bos{color:var(--soluk);font-style:italic;font-size:13px;}
pre{background:#fbf7ee;border:1px solid var(--cizgi);border-radius:12px;padding:14px;overflow:auto;font-size:12px;line-height:1.55;white-space:pre-wrap;color:#4b4134;font-family:Consolas,"Cascadia Mono",monospace;}
h3{font-family:Georgia,serif;font-weight:600;color:var(--baslik);margin:16px 0 4px;}
.altbilgi{color:var(--soluk);font-size:12px;text-align:center;margin-top:28px;}
@media (max-width:900px){.yerlesim{grid-template-columns:1fr;}.yan{position:static;}}
@media print{.yan,.filtre,.ok{display:none!important;} .yerlesim{display:block;} section.kapali .govde{display:block;} section{break-inside:avoid;}}
"""

JS = """
function filtrele(el){
  const q = el.value.toLowerCase();
  el.closest('section').querySelectorAll('tbody tr').forEach(tr => {
    tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
  });
}
// Menü bağlantıları: tarayıcının varsayılan '#bölüm' gezinmesi panel içindeki iframe'de (srcdoc) panelin
// kendi sayfasını yeniden yükler. Bu yüzden tıklamayı yakalayıp bölüme kendimiz kaydırıyoruz.
document.querySelectorAll('.yan a[href^="#"]').forEach(a => a.addEventListener('click', ev => {
  ev.preventDefault();
  const s = document.getElementById(a.getAttribute('href').slice(1));
  if (!s) return;
  s.classList.remove('kapali');
  s.scrollIntoView({behavior: 'smooth', block: 'start'});
}));
"""


def html_uret(veri: dict) -> str:
    BOLUM_NAV.clear()
    bolumler = []
    giris = veri["giris"]
    bilinen = veri["bilinen"]
    bilinen_anahtar = veri.get("bilinen_anahtar", set())

    def sinif_of(g):
        return giris_sinifi(g, bilinen, bilinen_anahtar)

    taninmayan = [g for g in giris if sinif_of(g) == "taninmayan"]
    yeni_ip = [g for g in giris if sinif_of(g) == "yeni_ip"]
    taninmayan_root = [g for g in taninmayan if g["kullanici"] == "root"]

    # Basarili girisler
    satirlar = []
    for g in sorted(giris, key=lambda x: x["zaman"], reverse=True):
        s = sinif_of(g)
        if s == "taninmayan":
            sinif = "!kirmizi" if g["kullanici"] == "root" else "!sari"
            durum = "TANINMAYAN IP ve anahtar"
        elif s == "yeni_ip":
            sinif = "!sari"
            durum = "Yeni IP, bilinen anahtar"
        else:
            sinif = "!yesil"
            durum = "Bilinen IP"
        satirlar.append(([g["zaman"], g["kullanici"], g["ip"], g["port"], g["yontem"],
                          g["anahtar"], durum], sinif))
    bolumler.append(bolum(
        "Başarılı SSH girişleri: kim, nereden, nasıl",
        "Her satır bir başarılı girişi temsil eder. Kırmızı: IP de anahtar da tanınmıyor ve kullanıcı root. "
        "Sarı: tanınmayan IP/anahtar, ya da yeni IP ama sizin anahtarınız (ev interneti gibi dinamik IP'lerde olur). "
        "Yeşil: bilinen IP. 'Anahtar parmak izi' sütunu girişte kullanılan SSH anahtarıdır.",
        tablo(["Zaman", "Kullanıcı", "IP", "Port", "Yöntem", "Anahtar parmak izi", "Durum"], satirlar)))

    dikkat = Counter((g["ip"], g["kullanici"], "Tanınmayan IP ve anahtar" if sinif_of(g) == "taninmayan"
                      else "Yeni IP, bilinen anahtar") for g in taninmayan + yeni_ip)
    bolumler.append(bolum(
        "Bilinen IP listesinde olmayan girişler",
        "Önce anahtara bakın: 'Yeni IP, bilinen anahtar' genellikle sizin kendi bağlantınızdır (IP'niz değişmiştir). "
        "'Tanınmayan IP ve anahtar' ise sizin olmayan bir anahtarla girildiği anlamına gelir; acil inceleyin. "
        "Bilinen anahtarlar bilinen-anahtar.txt dosyasındadır.",
        tablo(["IP", "Kullanıcı", "Durum", "Giriş sayısı"],
              [[ip, k, d, n] for (ip, k, d), n in dikkat.most_common()],
              bos="Bilinen listenin dışında başarılı giriş yok.")))

    basarisiz_satir = []
    for ip, n in veri["ip_basarisiz"].most_common(25):
        cls = "!kirmizi" if n >= 100 else ("!sari" if n >= 20 else "")
        basarisiz_satir.append(([ip, n], cls) if cls else [ip, n])
    bolumler.append(bolum(
        "Başarısız / geçersiz denemeler (kaba kuvvet)",
        "Bu denemeler genellikle internetteki otomatik botlardan gelir. Parola girişi kapalıysa sunucuya zarar veremez, "
        "ama kayıt ve kaynak tüketir. 100+ deneme yapan IP'ler engellenmelidir.",
        tablo(["IP", "Deneme sayısı"], basarisiz_satir, bos="Başarısız deneme yok.")))

    bolumler.append(bolum(
        "Denenen kullanıcı adları",
        "Botların hangi kullanıcı adlarını denediği. 'root', 'admin', 'ubuntu' gibi adlar sık görülür.",
        tablo(["Kullanıcı", "Deneme sayısı"],
              [[k, n] for k, n in veri["kullanici_denemeleri"].most_common(15)], bos="Yok.")))

    bolumler.append(bolum(
        "Yetkili SSH anahtarları ve SSH ayarları",
        "Sunucuya anahtarla girebilen anahtarlar ve etkin SSH ayarları. Tanımadığınız bir anahtar varsa hemen kaldırın.",
        tablo(["Anahtar (parmak izi ve ad)"], [[s] for s in veri["anahtarlar"]], bos="Anahtar bulunamadı.")
        + tablo(["SSH ayarı"], [[s] for s in veri["sshd"]], bos="Ayar okunamadı.")))

    bolumler.append(bolum(
        "Güvenlik duvarı (ufw) kuralları",
        "Kurallar numaralı sırayla işlenir. Bir DENY kuralının SSH'yi engellemesi için SSH ALLOW kuralından önce olması gerekir.",
        pre(veri["ufw"])))
    bolumler.append(bolum("fail2ban (sshd hapsi)", "Otomatik yasaklanan IP'ler ve toplam sayılar.", pre(veri["f2b"])))

    bolumler.append(bolum(
        "Şu an bağlı SSH oturumları",
        "Şu an sunucuya bağlı oturumlar. Bilinmeyen bir IP burada görünüyorsa acil inceleme gerekir.",
        pre(veri["who"])))
    bolumler.append(bolum("Son oturumlar (last)", "Sistemin son oturum geçmişi. Reboot kayıtları listelenmez.", pre(veri["last"])))
    bolumler.append(bolum(
        "Dinleyen portlar",
        "Sunucuda dışarıya açık servisler. Bilinmeyen bir port varsa inceleyin.", pre(veri["listen"])))
    bolumler.append(bolum(
        "Kurulu bağlantılar (established)",
        "Sunucunun şu an kurduğu TCP bağlantıları. Yabancı IP'lere giden süreçler şüpheli olabilir.", pre(veri["estab"])))
    bolumler.append(bolum(
        "En çok CPU kullanan süreçler",
        "Madencilik veya arka kapı süreçlerini bulmak için. /tmp veya /dev/shm gibi yerlerden çalışanlar kontrol edilmeli.",
        pre(veri["ps"])))
    bolumler.append(bolum(
        "Zamanlanmış işler (cron)",
        "Her kullanıcının cron görevleri. Tanımadığınız bir komut varsa sunucu bozulmuş olabilir.", pre(veri["cron"])))

    nginx_html = ""
    for dosya, d in veri["nginx"].items():
        supheli_satir = [(list(s), "!sari") for s in d["supheli"]]
        nginx_html += f"""
        <h3>{e(dosya)} &middot; {d['toplam']} istek</h3>
        <p class="aciklama">En çok istek yapan IP'ler, HTTP kodları, şüpheli yol denemeleri ve başarılı POST istekleri.</p>
        <b>En çok istek yapan IP'ler</b>{tablo(["IP", "İstek"], d["ip"])}
        <b>HTTP durum kodları</b>{tablo(["Kod", "Adet"], d["durum"])}
        <b>Şüpheli yol denemeleri (.env, .git, phpmyadmin, eval vb.)</b>{tablo(["IP", "Metot", "Yol", "Kod"], supheli_satir, bos="Şüpheli yol denemesi yok.")}
        <b>Başarılı POST istekleri (2xx)</b>{tablo(["IP", "POST sayısı"], d["post2xx"], bos="Yok.")}
        """
    bolumler.append(bolum(
        "Web sunucusu (nginx) özeti",
        "Her site için son istek kayıtlarının özeti. Şüpheli yollara 200 dönmesi veya başarılı POST'lar dikkat gerektirir.",
        nginx_html or '<p class="bos">Nginx log okunamadı.</p>'))

    bolumler.append(bolum(
        "Son 7 günde değişen dosyalar",
        "/root, /var/www, /etc/nginx ve /etc/cron.d altında değişen dosyalar. Siz değiştirmediyseniz incelenmeli.",
        pre(veri["changed"])))
    bolumler.append(bolum("Sunucu durumu", "Çalışma süresi, yük ve disk kullanımı.", pre(veri["sunucu_durum"])))

    # Ust kart: rozetler ve KPI kutulari
    rozet = []
    if taninmayan_root:
        rozet.append('<span class="rozet r-kirmizi">Tanınmayan IP ve anahtarla root girişi var</span>')
    if taninmayan:
        rozet.append('<span class="rozet r-sari">Tanınmayan IP ve anahtarla başarılı giriş var</span>')
    if yeni_ip:
        rozet.append('<span class="rozet r-sari">Yeni IP\'den bilinen anahtarla giriş var (dinamik IP olabilir)</span>')
    if not rozet:
        rozet.append('<span class="rozet r-yesil">Tanınmayan başarılı giriş yok</span>')

    basarisiz_toplam = sum(veri["ip_basarisiz"].values())
    kutular = f"""
    <div class="kutu">
      <div class="kart"><b>{len(giris)}</b><span>Başarılı SSH girişi ({veri['gun']} gün)</span></div>
      <div class="kart{' uyari' if taninmayan else ''}"><b>{len(taninmayan)}</b><span>Tanınmayan IP ve anahtarla giriş</span></div>
      <div class="kart"><b>{len(yeni_ip)}</b><span>Yeni IP, bilinen anahtar</span></div>
      <div class="kart"><b>{basarisiz_toplam}</b><span>Başarısız / geçersiz deneme</span></div>
      <div class="kart"><b>{len(veri['ip_basarisiz'])}</b><span>Tekil saldırı IP'si</span></div>
    </div>"""

    nav = "".join(f'<a href="#{sid}">{e(baslik)}</a>' for sid, baslik in BOLUM_NAV)
    if veri.get("kapsam_eksik"):
        kapsam_notu = ('<div class="ust" style="color:var(--sari)">Not: sunucudaki giriş kayıtları '
                       + (f"yalnızca {e(veri['log_baslangic'])} tarihinden itibaren var" if veri.get("log_baslangic")
                          else "okunamadı")
                       + f"; istenen {veri['gun']} günün tamamı kapsanmıyor olabilir.</div>")
    else:
        kapsam_notu = ""

    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sunucu güvenlik raporu - {e(veri['host'])}</title>
<style>{CSS}</style></head>
<body>
<div class="yerlesim">
  <aside class="yan">
    <div class="marka">Güvenlik Raporu</div>
    <div class="yan-alt">{e(veri['host'])}</div>
    <a href="#ust">Başa dön</a>
    {nav}
  </aside>
  <main>
    <div class="ust-kart" id="ust">
      <h1>Sunucu güvenlik raporu</h1>
      <div class="ust">Sunucu: {e(veri['host'])} &middot; Oluşturma: {e(veri['zaman'])} &middot; Kapsam: son {veri['gun']} gün ({e(veri.get('auth_kaynak', 'auth.log'))})</div>
      {kapsam_notu}
      <div>{''.join(rozet)}</div>
      {kutular}
    </div>
    {''.join(bolumler)}
    <p class="altbilgi">Bu rapor salt okuma komutlarıyla üretilmiştir. Sunucuda hiçbir değişiklik yapılmamıştır.</p>
  </main>
</div>
<script>{JS}</script>
</body></html>"""
