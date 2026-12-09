import os, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import guvenlik_duvari as g

ORNEK = """Status: active

     To                         Action      From
     --                         ------      ----
[ 1] Anywhere                   DENY IN     4.2.2.2               # brute-force
[ 2] Anywhere                   DENY IN     4.2.2.1               # brute-force
[ 3] 22/tcp                     ALLOW IN    Anywhere                   # SSH
[ 4] 80/tcp                     ALLOW IN    Anywhere                   # HTTP
[ 5] 208.67.222.222              DENY OUT    Anywhere                   (out) # Zararli yuk sunucusu
[ 6] Anywhere                   DENY IN     208.67.222.123              # x
[ 7] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # SSH
[ 8] Anywhere (v6)              DENY IN     2620:fe::fe              # v6 etkisiz (ALLOW'dan sonra)
"""

k = g.kurallari_ayristir(ORNEK)
assert len(k) == 8, len(k)
assert g.ilk_izin_no(k, False) == 3 and g.ilk_izin_no(k, True) == 7
d = g.ip_durumlari(ORNEK, ["4.2.2.2", "208.67.222.123", "8.8.8.8", "2620:fe::fe", "2620:fe::fd"])
assert d["4.2.2.2"] == {"durum": "etkili", "kural_no": 1}, d
assert d["208.67.222.123"] == {"durum": "etkisiz", "kural_no": 6}, d
assert d["8.8.8.8"]["durum"] == "yok"
assert d["2620:fe::fe"] == {"durum": "etkisiz", "kural_no": 8}, d      # IPv6: kendi ailesinin ALLOW'una gore
assert d["2620:fe::fd"]["durum"] == "yok"
assert g.ip_durumlari(ORNEK, ["208.67.222.222"])["208.67.222.222"]["durum"] == "yok"   # DENY OUT sayilmaz
print("ayristirma OK (IPv4 + IPv6)")

assert g.ip_dogrula("208.67.222.123") == "208.67.222.123"
assert g.ip_dogrula("2620:00FE:0000:0000:0000:0000:0000:0009") == "2620:fe::9"
for kotu in ["10.0.0.1", "127.0.0.1", "192.168.1.5", "0.0.0.0", "999.1.1.1", "1.2.3", "a;rm -rf /", "1.2.3.4; id", "::1",
             "fe80::1", "fe80::1%eth0", "fd00::1", "2001:db8::1", "::ffff:1.2.3.4", "224.0.0.1", "ff02::1", "1.2.3.4/24", ""]:
    assert g.ip_dogrula(kotu) is None, kotu
print("ip_dogrula OK")

GERCEK = """-N ufw-user-input
-A ufw-user-input -s 208.67.220.220/32 -j DROP
-A ufw-user-input -s 208.67.222.123/32 -j DROP
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-input -s 9.9.9.9/32 -j DROP
-N ufw6-user-input
-A ufw6-user-input -s 2620:fe::fe/128 -j DROP
-A ufw6-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw6-user-input -s 2620:fe::fc/128 -j DROP
"""
kd = g.kernel_durumlari(GERCEK, ["208.67.220.220", "208.67.222.123", "9.9.9.9", "1.1.1.1", "2620:fe::fe", "2620:fe::fc", "2620:fe::fa"])
assert kd == {"208.67.220.220": "etkili", "208.67.222.123": "etkili", "9.9.9.9": "etkisiz", "1.1.1.1": "yok",
              "2620:fe::fe": "etkili", "2620:fe::fc": "etkisiz", "2620:fe::fa": "yok"}, kd
# On eki karisikligi: 1.2.3.4 ile 1.2.3.45
assert g.kernel_durumlari("-A ufw-user-input -s 1.2.3.45/32 -j DROP\n", ["1.2.3.4"]) == {"1.2.3.4": "yok"}
assert g.kernel_durumlari("", ["1.1.1.1"]) == {"1.1.1.1": "okunamadi"}
assert g.kernel_durumlari("iptables: Permission denied", ["1.1.1.1"]) == {"1.1.1.1": "okunamadi"}
# IPv6 zinciri yoksa IPv6 okunamadi, IPv4 etkilenmez
sadece4 = "-A ufw-user-input -s 1.1.1.1/32 -j DROP\n-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT\n"
kk = g.kernel_durumlari(sadece4, ["1.1.1.1", "2620:fe::fe"])
assert kk == {"1.1.1.1": "etkili", "2620:fe::fe": "okunamadi"}, kk
b = g.birlesik_durum(ORNEK, "-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT", ["208.67.222.123"])
assert b["208.67.222.123"]["durum"] == "etkisiz" and b["208.67.222.123"]["kernel"] == "yok", b
print("kernel dogrulama OK")

if shutil.which("bash") is None:
    print("UYARI: bash bulunamadi; betik (bash) testleri atlandi")
    sys.exit(0)

# ---- Betik: sahte ufw/iptables/ip6tables/ss ile ----
HARNESS = r'''
UFW_DOSYA="__DOSYA__"
render() { local n l; n=1; while IFS= read -r l; do printf "[%2d] %s\n" "$n" "$l"; n=$((n+1)); done < "$UFW_DOSYA"; }
ufw() {
  local ip pos yeni v4sayi n
  case "$1 $2" in
    "status numbered") render ;;
    "--force delete") sed -i "${3}d" "$UFW_DOSYA" ;;
    "insert "*)
      pos="$2"; ip="$5"
      v4sayi=$(grep -vc "(v6)" "$UFW_DOSYA")
      case "$ip" in *:*)
        if [ "$pos" -le "$v4sayi" ]; then echo "ERROR: Invalid position '$pos'"; return 1; fi
        yeni="Anywhere (v6)              DENY IN     $ip               # panel" ;;
      *) yeni="Anywhere                   DENY IN     $ip               # panel" ;; esac
      { head -n $((pos-1)) "$UFW_DOSYA"; echo "$yeni"; tail -n +$pos "$UFW_DOSYA"; } > "$UFW_DOSYA.new"; mv "$UFW_DOSYA.new" "$UFW_DOSYA" ;;
  esac
}
iptables() {
  local ip l
  [ "$1 $2" = "-S ufw-user-input" ] || return 0
  while IFS= read -r l; do
    case "$l" in
      *"(v6)"*) ;;
      *"DENY IN"*) ip=$(echo "$l" | awk '{print $4}'); echo "-A ufw-user-input -s $ip/32 -j DROP" ;;
      *"22/tcp"*"ALLOW IN"*) echo "-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT" ;;
      *"80/tcp"*"ALLOW IN"*) echo "-A ufw-user-input -p tcp -m tcp --dport 80 -j ACCEPT" ;;
    esac
  done < "$UFW_DOSYA"
}
ip6tables() {
  local ip l
  [ "$1 $2" = "-S ufw6-user-input" ] || return 0
  while IFS= read -r l; do
    case "$l" in
      *"(v6)"*"DENY IN"*) ip=$(echo "$l" | awk '{print $5}'); echo "-A ufw6-user-input -s $ip/128 -j DROP" ;;
      *"(v6)"*"22/tcp"*) ;;
      *"22/tcp (v6)"*"ALLOW IN"*) echo "-A ufw6-user-input -p tcp -m tcp --dport 22 -j ACCEPT" ;;
    esac
  done < "$UFW_DOSYA"
}
# Acik baglanti benzetimi: BAGLI_IPLER icindeki IP'ler "baglidir"; ss -K cagrilinca silinir
ss() {
  local ip
  case "$*" in
    *"-K"*) for ip in $BAGLI_IPLER; do case " $*" in *" $ip"*) BAGLI_IPLER="${BAGLI_IPLER//$ip/}"; echo "$ip" >> "$UFW_DOSYA.kesildi" ;; esac; done ;;
    *"-Htnp"*) ;;
    *"-Htn"*) for ip in $BAGLI_IPLER; do case " $*" in *" $ip"*) echo "ESTAB 0 0 1.1.1.1:22 $ip:5555" ;; esac; done ;;
  esac
}
sleep() { :; }
export SSH_CLIENT="5.5.5.5 50000 22"
'''


def calistir(ufw_baslangic, ipler, bagli=""):
    betik = g.engel_betigi(ipler, "20261209")
    with tempfile.TemporaryDirectory() as t:
        durum = os.path.join(t, "ufw.txt").replace("\\", "/")
        kurallar = [l.split("]", 1)[1].strip() for l in ufw_baslangic.splitlines() if l.startswith("[")]
        open(durum, "w", encoding="utf-8").write("\n".join(kurallar) + "\n")
        harness = HARNESS.replace("__DOSYA__", durum) + f'BAGLI_IPLER="{bagli}"\n'
        c = subprocess.run(["bash", "-s"], input=(harness + betik).encode(), capture_output=True, timeout=60)
        out = c.stdout.decode()
        kesildi = open(durum + ".kesildi").read().split() if os.path.exists(durum + ".kesildi") else []
    return out, c.stderr.decode(), kesildi


out, err, kesildi = calistir(ORNEK, ["208.67.222.123", "8.8.4.4", "4.2.2.2", "5.5.5.5", "2620:fe::fe", "2620:fe::fb"],
                             bagli="208.67.222.123 4.2.2.2 2620:fe::fb")
print(out)
if err.strip():
    print("STDERR:", err)
olaylar, ufw, kern = g.engel_sonucu_ayristir(out)
sonuc = {o["ip"]: o["sonuc"] for o in olaylar if o["sonuc"] != "BAGLANTI"}
assert sonuc["208.67.222.123"] == "ENGELLENDI", sonuc       # IPv4 etkisizdi -> tasindi
assert sonuc["8.8.4.4"] == "ENGELLENDI", sonuc            # yoktu -> eklendi
assert sonuc["4.2.2.2"] == "ZATEN", sonuc            # zaten etkili
assert sonuc["5.5.5.5"] == "ATLANDI", sonuc               # kendi IP
assert sonuc["2620:fe::fe"] == "ENGELLENDI", sonuc      # IPv6 etkisizdi -> IPv6 listesinin basina tasindi
assert sonuc["2620:fe::fb"] == "ENGELLENDI", sonuc      # IPv6 yoktu -> eklendi (insert 1 olmadan)
ipler = list(sonuc)
bd = g.birlesik_durum(ufw, kern, ipler)
for ip in ["208.67.222.123", "8.8.4.4", "4.2.2.2", "2620:fe::fe", "2620:fe::fb"]:
    assert bd[ip]["durum"] == "etkili" and bd[ip]["kernel"] == "etkili", (ip, bd[ip])
assert bd["5.5.5.5"]["durum"] == "yok", bd["5.5.5.5"]
assert sum(1 for kk in g.kurallari_ayristir(ufw) if kk["kaynak"] == "208.67.222.123") == 1   # yinelenen kayit yok
print("betik: engel + IPv6 + siralama OK")

# Acik baglantilar kesilmeli: hem yeni engellenen hem 'zaten engelli' IP'ler icin
bag = {o["ip"]: o["not"].split() for o in olaylar if o["sonuc"] == "BAGLANTI"}
assert bag["208.67.222.123"] == ["1", "0"], bag              # 1 baglanti vardi, kesildi
assert bag["4.2.2.2"] == ["1", "0"], bag               # ZATEN engelliydi ama acik baglanti vardi -> kesildi
assert bag["2620:fe::fb"] == ["1", "0"], bag
assert bag["8.8.4.4"] == ["0", "0"], bag
assert "5.5.5.5" not in bag                                  # kendi IP'ye dokunulmaz
assert set(kesildi) == {"208.67.222.123", "4.2.2.2", "2620:fe::fb"}, kesildi
print("acik baglantilari kesme OK")

# Istemci IP yoksa hicbir sey yapmamali
betik = g.engel_betigi(["8.8.4.4"], "20261209")
cikti = subprocess.run(["bash", "-s"], input=("unset SSH_CLIENT\nufw() { echo CAGRILDI; }\n" + betik).encode(), capture_output=True, timeout=30)
assert b"CAGRILDI" not in cikti.stdout and b"istemci-ip-belirlenemedi" in cikti.stdout, cikti.stdout
print("istemci-ip korumasi OK")

# Enjeksiyon / gecersiz deger betik uretimini durdurmali
for kotu in ["1.2.3.4; id", "1.2.3.4 && x", "$(id)", "10.0.0.1", "::1", "2001:db8::1", "1.2.3.4\nid"]:
    for fn in (lambda x: g.engel_betigi([x], "20261209"), lambda x: g.durum_betigi([x])):
        try:
            fn(kotu); raise SystemExit("GECTI: " + repr(kotu))
        except ValueError:
            pass
for kotu in ["2026120", "20261209; id"]:
    try:
        g.engel_betigi(["8.8.8.8"], kotu); raise SystemExit("TARIH GECTI " + kotu)
    except ValueError:
        pass
print("enjeksiyon korumasi OK")

# Salt okunur durum betigi
db = g.durum_betigi(["8.8.8.8", "2620:fe::fe"])
assert "ufw insert" not in db and "delete" not in db and "kill" not in db.split("baglantilari_kes()")[-1].split("for ip in")[-1]
print("durum betigi salt okunur OK")
