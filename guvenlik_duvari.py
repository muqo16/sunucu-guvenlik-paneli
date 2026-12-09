"""
ufw (güvenlik duvarı) yardımcıları: kural ayrıştırma, engel durumu ve engel betiği. IPv4 ve IPv6.

Önemli noktalar:
- ufw kuralları SIRAYLA uygulanır. Bir engelin işe yaraması için ilk ALLOW kuralından ÖNCE
  durması gerekir. Bu modül engeli her zaman o sıraya göre ekler ve sonucu doğrular.
- IPv6 kuralları ufw'de ayrı bir listede tutulur (numaraları IPv4'ten sonra başlar). Bu yüzden
  IPv6 engeli "1. sıraya" değil, IPv6 kurallarının başına eklenir.
- ufw/iptables yalnızca YENİ bağlantıları engeller; zaten kurulmuş (ESTABLISHED) bağlantılar
  kural listesinden önce kabul edilir ve devam eder. Bu yüzden engelden sonra o IP'nin açık
  bağlantıları ayrıca kesilir (ss -K, sshd oturumları için sshd süreci sonlandırılır).
"""
import ipaddress
import re

KURAL_RE = re.compile(
    r"^\[\s*(\d+)\]\s+(\S.*?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?: (IN|OUT|FWD))?\s+(\S.*?)(?:\s+#\s*(.*))?$"
)

MAX_IP = 40


def ip_dogrula(deger):
    """Engellenebilir bir genel IPv4/IPv6 ise normalize edilmiş metni, değilse None döner."""
    metin = str(deger).strip()
    if not metin or "%" in metin or "/" in metin:
        return None
    try:
        ip = ipaddress.ip_address(metin)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return None
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified):
        return None
    return str(ip)


def _normalize(kaynak: str) -> str:
    """Kural kaynağını karşılaştırma için normalize eder (/32, /128 ve IPv6 yazımı)."""
    k = kaynak.split("/")[0].strip()
    try:
        return str(ipaddress.ip_address(k))
    except ValueError:
        return k


def kurallari_ayristir(metin: str):
    """`ufw status numbered` çıktısını kural listesine çevirir."""
    kurallar = []
    for satir in metin.splitlines():
        m = KURAL_RE.match(satir.rstrip())
        if not m:
            continue
        hedef, kaynak = m.group(2).strip(), m.group(5).strip()
        kurallar.append({
            "no": int(m.group(1)), "hedef": hedef, "eylem": m.group(3),
            "yon": m.group(4) or "IN", "kaynak": kaynak, "yorum": (m.group(6) or "").strip(),
            "v6": "(v6)" in hedef or "(v6)" in kaynak,
        })
    return kurallar


def ilk_izin_no(kurallar, v6: bool = False):
    """İlk ALLOW (gelen) kuralının numarası (IPv4 veya IPv6 listesi için); yoksa None."""
    nolar = [k["no"] for k in kurallar if k["eylem"] == "ALLOW" and k["yon"] == "IN" and k["v6"] == v6]
    return min(nolar) if nolar else None


def ip_durumlari(metin: str, ipler):
    """Her IP için {'durum': 'etkili'|'etkisiz'|'yok', 'kural_no': n|None} döner.

    etkili : DENY kuralı var ve aynı ailedeki (IPv4/IPv6) ilk ALLOW kuralından önce
    etkisiz: DENY kuralı var ama ALLOW'dan sonra (engel yazılı ama SIRA YANLIŞ, trafik girer)
    yok    : kural yok
    """
    kurallar = kurallari_ayristir(metin)
    sonuc = {}
    for ip in ipler:
        v6 = ":" in ip
        izin = ilk_izin_no(kurallar, v6)
        bulunan = [k for k in kurallar
                   if k["eylem"] == "DENY" and k["yon"] == "IN" and k["v6"] == v6 and _normalize(k["kaynak"]) == ip]
        if not bulunan:
            sonuc[ip] = {"durum": "yok", "kural_no": None}
            continue
        ilk = min(bulunan, key=lambda k: k["no"])
        etkili = izin is None or ilk["no"] < izin
        sonuc[ip] = {"durum": "etkili" if etkili else "etkisiz", "kural_no": ilk["no"]}
    return sonuc


def kernel_durumlari(metin: str, ipler):
    """`iptables -S ufw-user-input` ve `ip6tables -S ufw6-user-input` çıktısından GERÇEK kural sırasını okur.

    ufw listesinde kural yazılı görünse bile işe yarayıp yaramadığını burası söyler:
    IP'ye ait DROP kuralı, aynı zincirdeki ilk ACCEPT kuralından önce olmalıdır.
    Döner: {ip: 'etkili'|'etkisiz'|'yok'|'okunamadi'}
    """
    satirlar = [s.strip() for s in metin.splitlines()]
    zincir4 = [s for s in satirlar if s.startswith("-A ufw-user-input ")]
    zincir6 = [s for s in satirlar if s.startswith("-A ufw6-user-input ")]
    sonuc = {}
    for ip in ipler:
        v6 = ":" in ip
        zincir, maske = (zincir6, "/128") if v6 else (zincir4, "/32")
        if not zincir:
            sonuc[ip] = "okunamadi"
            continue
        ilk_accept = next((i for i, s in enumerate(zincir) if s.endswith("-j ACCEPT")), None)
        sira = next((i for i, s in enumerate(zincir)
                     if f"-s {ip}{maske} " in s + " " and s.endswith(("-j DROP", "-j REJECT"))), None)
        if sira is None:
            sonuc[ip] = "yok"
        elif ilk_accept is None or sira < ilk_accept:
            sonuc[ip] = "etkili"
        else:
            sonuc[ip] = "etkisiz"
    return sonuc


def birlesik_durum(ufw_metni: str, kernel_metni: str, ipler):
    """ufw listesi VE çekirdek kuralları birlikte değerlendirilir.

    'etkili' ancak ikisi de etkiliyse verilir. Biri kural gösterip diğeri göstermiyorsa 'etkisiz'
    (engel yazılmış ama çalışmıyor) denir. İkisi de kural bulamazsa 'yok'.
    """
    ufw = ip_durumlari(ufw_metni, ipler)
    kernel = kernel_durumlari(kernel_metni, ipler)
    sonuc = {}
    for ip in ipler:
        u, k = ufw[ip]["durum"], kernel[ip]
        if k == "okunamadi":
            durum = u                      # çekirdek okunamadı: sadece ufw'ye göre; çağıran bunu 'doğrulanamadı' sayar
        elif u == "etkili" and k == "etkili":
            durum = "etkili"
        elif u == "yok" and k == "yok":
            durum = "yok"
        else:
            durum = "etkisiz"
        sonuc[ip] = {"durum": durum, "kural_no": ufw[ip]["kural_no"], "kernel": k}
    return sonuc


# ---- Sunucuda çalışacak bash betikleri --------------------------------------------------
# Düz (f-string olmayan) şablonlar: __LISTE__ ve __TARIH__ doğrulanmış değerlerle değiştirilir.

_ORTAK = r"""
satirlar() { if [ "$1" = "1" ]; then ufw status numbered | grep -F "(v6)"; else ufw status numbered | grep -vF "(v6)"; fi; }
ilk_izin() { satirlar "$1" | grep -E "ALLOW IN" | head -1 | sed -E 's/^\[ *([0-9]+)\].*/\1/'; }
kural_no() { r="${2//./\\.}"; satirlar "$1" | grep -E "DENY IN +$r( |$)" | head -1 | sed -E 's/^\[ *([0-9]+)\].*/\1/'; }
baglanti_sayisi() { ss -Htn state established dst "$1" 2>/dev/null | wc -l; }
baglantilari_kes() {
  ip="$1"; once="$(baglanti_sayisi "$ip")"
  if [ "$once" -gt 0 ]; then
    ss -K -tn state established dst "$ip" >/dev/null 2>&1 || true
    sleep 1
    for pid in $(ss -Htnp state established dst "$ip" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u); do
      [ "$(ps -o comm= -p "$pid" 2>/dev/null)" = "sshd" ] && kill "$pid" 2>/dev/null
    done
    sleep 1
  fi
  echo "BAGLANTI $ip $once $(baglanti_sayisi "$ip")"
}
"""

_ENGEL = r"""set -u
istemci="${SSH_CLIENT:-}"
istemci="${istemci%% *}"
if [ -z "$istemci" ]; then echo "HATA istemci-ip-belirlenemedi"; exit 3; fi
""" + _ORTAK + r"""
for ip in __LISTE__; do
  v6=0; case "$ip" in *:*) v6=1;; esac
  if [ "$ip" = "$istemci" ]; then echo "ATLANDI $ip kendi-ip"; continue; fi
  izin="$(ilk_izin "$v6")"; no="$(kural_no "$v6" "$ip")"
  if [ -n "$no" ] && { [ -z "$izin" ] || [ "$no" -lt "$izin" ]; }; then echo "ZATEN $ip $no"; baglantilari_kes "$ip"; continue; fi
  if [ -n "$no" ]; then ufw --force delete "$no" >/dev/null 2>&1 || { echo "HATA $ip eski-kural-silinemedi"; continue; }; fi
  # IPv4: 1. sıra. IPv6: ufw IPv6 kurallarını ayrı numaralar ve '1' kabul etmez; IPv6 listesinin başına eklenir.
  if [ "$v6" = "1" ]; then konum="$(satirlar 1 | head -1 | sed -E 's/^\[ *([0-9]+)\].*/\1/')"; else konum=1; fi
  if [ -z "$konum" ]; then konum=1; fi
  if ufw insert "$konum" deny from "$ip" to any comment "panel-engel-__TARIH__" >/dev/null 2>&1; then
    echo "ENGELLENDI $ip"; baglantilari_kes "$ip"
  else echo "HATA $ip eklenemedi"; fi
done
echo "#DURUM"
ufw status numbered
echo "#KERNEL"
iptables -S ufw-user-input 2>/dev/null
ip6tables -S ufw6-user-input 2>/dev/null
"""

_DURUM = r"""set -u
""" + _ORTAK + r"""
for ip in __LISTE__; do n="$(baglanti_sayisi "$ip")"; echo "BAGLANTI $ip $n $n"; done
echo "#DURUM"
ufw status numbered
echo "#KERNEL"
iptables -S ufw-user-input 2>/dev/null
ip6tables -S ufw6-user-input 2>/dev/null
"""


def _liste_dogrula(ipler):
    for ip in ipler:
        if ip_dogrula(ip) != ip or not re.fullmatch(r"[0-9a-f:.]+", ip):
            raise ValueError("Geçersiz IP")


def _betik_olustur(sablon: str, ipler, tarih: str = "") -> str:
    return sablon.replace("__LISTE__", " ".join(ipler)).replace("__TARIH__", tarih)


def engel_betigi(ipler, tarih: str) -> str:
    """IP'leri engelleyen ve açık bağlantılarını kesen bash betiğini üretir (IPv4 ve IPv6).

    ipler ip_dogrula ile doğrulanmış (normalize) olmalıdır. Betik kendi bağlantı IP'nizi asla
    engellemez; istemci adresi belirlenemezse hiçbir şey yapmaz.
    """
    _liste_dogrula(ipler)
    if not re.fullmatch(r"\d{8}", tarih):
        raise ValueError("Geçersiz tarih")
    return _betik_olustur(_ENGEL, ipler, tarih)


def durum_betigi(ipler) -> str:
    """Salt okunur: IP başına açık bağlantı sayısı + ufw listesi + çekirdek kuralları."""
    _liste_dogrula(ipler)
    return _betik_olustur(_DURUM, ipler)


def engel_sonucu_ayristir(cikti: str):
    """Betik çıktısını (olaylar, ufw_metni, kernel_metni) olarak ayırır.

    olaylar: ENGELLENDI/ZATEN/ATLANDI/HATA ve BAGLANTI (ip, 'önce sonra' açık bağlantı sayıları).
    """
    olaylar, ufw_satirlari, kernel_satirlari, mod = [], [], [], None
    for satir in cikti.splitlines():
        if satir.strip() == "#DURUM":
            mod = "ufw"
            continue
        if satir.strip() == "#KERNEL":
            mod = "kernel"
            continue
        if mod == "ufw":
            ufw_satirlari.append(satir)
        elif mod == "kernel":
            kernel_satirlari.append(satir)
        else:
            parcalar = satir.split(None, 2)
            if len(parcalar) >= 2 and parcalar[0] in ("ENGELLENDI", "ZATEN", "ATLANDI", "HATA", "BAGLANTI"):
                olaylar.append({"sonuc": parcalar[0], "ip": parcalar[1],
                                "not": parcalar[2] if len(parcalar) > 2 else ""})
    return olaylar, "\n".join(ufw_satirlari), "\n".join(kernel_satirlari)
