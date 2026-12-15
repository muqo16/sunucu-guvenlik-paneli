# Sunucu Güvenlik Paneli

**Linux sunucunuzun SSH girişlerini, kaba kuvvet saldırılarını ve güvenlik duvarını kendi bilgisayarınızda denetleyen; şüpheli IP'leri sıra hatası yapmadan engelleyip engelin gerçekten çalıştığını doğrulayan, yerel çalışan bir güvenlik paneli.**

![Sürüm: v1.1.0](https://img.shields.io/badge/s%C3%BCr%C3%BCm-v1.1.0-orange.svg)
![Lisans: MIT](https://img.shields.io/badge/lisans-MIT-green.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Sunucuya kurulum gerekmez](https://img.shields.io/badge/sunucuya-kurulum%20gerekmez-brightgreen.svg)

Bu araç **sunucunuza hiçbir şey kurmaz**. Bilgisayarınızda küçük bir web paneli açar, SSH ile sunucunuza bağlanır, yalnızca okuma komutlarıyla kayıtları toplar ve size okunabilir, açıklamalı bir rapor sunar. Tek yazma işlemi, sizin onayınızla yaptığınız IP engellemesidir.

| Panel girişi | Rapor özeti | Engel yönetimi |
|:---:|:---:|:---:|
| [![Panel girişi](docs/ekran-goruntuleri/01-panel-giris.png)](docs/ekran-goruntuleri/01-panel-giris.png) | [![Rapor özeti](docs/ekran-goruntuleri/02-rapor-ozet.png)](docs/ekran-goruntuleri/02-rapor-ozet.png) | [![Engel yönetimi](docs/ekran-goruntuleri/03-engel-yonetimi.png)](docs/ekran-goruntuleri/03-engel-yonetimi.png) |

> Görüntüler **demo modundan** alınmıştır. Tüm adresler belgeleme için ayrılmış örnek bloklardandır (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`); gerçek bir sunucuya veya kişiye ait değildir.

---

## İçindekiler
- [Ne işe yarar?](#ne-işe-yarar)
- [Özellikler](#özellikler)
- [Kurulum](#kurulum)
- [Kullanım](#kullanım)
- [Demo modu](#demo-modu)
- [Yapılandırma](#yapılandırma)
- [Sunucuda çalıştırılan komutlar](#sunucuda-çalıştırılan-komutlar)
- [Güvenlik tasarımı](#güvenlik-tasarımı)
- [Sınırlamalar](#sınırlamalar)
- [Testler](#testler)
- [Sürüm notları](#sürüm-notları)
- [Sorumluluk reddi](#sorumluluk-reddi)
- [Lisans](#lisans)
- [English summary](#english-summary)

---

## Ne işe yarar?

İnternete açık bir Linux sunucusu (VPS) saatler içinde otomatik tarayıcıların hedefi olur. Şu soruların cevabını bulmak çoğu zaman log dosyalarında kaybolur:

- **Sunucuma kim, nereden, hangi anahtarla girdi?** Bu giriş benim muydu?
- **Kaç saldırı denemesi oldu, kimden geldi?**
- **Bir IP'yi engelledim, ama gerçekten engellendi mi?**
- **Engellediğim IP'nin hâlâ açık bir oturumu var mı?**

Bu panel bu soruları tek ekranda cevaplar.

### Özellikle çözdüğü iki sinsi sorun

1. **"Engelledim sandım ama içeri girmeye devam ediyor."** Güvenlik duvarı (`ufw`) kuralları **sırayla** işler. Bir IP engelini, SSH'ye izin veren kuraldan *sonra* eklerseniz kural listede görünür ama hiçbir işe yaramaz. Panel engeli her zaman doğru sıraya ekler, mevcut yanlış sıradaki bir kuralı düzeltir ve sonucu **iki ayrı yerden** doğrular (`ufw` listesi ve çekirdekteki gerçek `iptables`/`ip6tables` kuralları). Doğrulanamayan engel için "engellendi" demez.
2. **"Engelledim ama bağlantısı hâlâ açık."** Güvenlik duvarı kurulmuş (`ESTABLISHED`) bağlantıları kural listesinden önce kabul eder. Yani engellediğiniz IP'nin açık bir SSH oturumu varsa engelden sonra da çalışmaya devam eder. Panel engellemeden sonra o IP'nin açık bağlantılarını kapatır ve kaç tanesinin kapandığını raporlar.

Ek olarak, **ev interneti gibi dinamik IP'lerde** sürekli yanlış alarm almamanız için girişleri IP'ye göre değil, **kullandığınız SSH anahtarına göre** de sınıflandırır (aşağıya bakın).

## Özellikler

- **Giriş analizi:** Başarılı SSH girişleri; kim (`kullanıcı`), nereden (`IP`, `port`), nasıl (`publickey`/`password`), hangi anahtarla (parmak izi).
- **Akıllı sınıflandırma:** Her girişi üç gruba ayırır.
  - **Bilinen IP:** Sizin listenizdeki ya da şu an bağlandığınız IP.
  - **Yeni IP, bilinen anahtar:** IP'niz değişmiş ama giriş sizin anahtarınızla. Dinamik IP'de normaldir, bilgi amaçlı gösterilir.
  - **Tanınmayan IP ve anahtar:** Asıl alarm. Özellikle `root` ise kırmızı işaretlenir.
- **Kaba kuvvet özeti:** Hangi IP kaç kez denedi, hangi kullanıcı adları denendi.
- **Engel yönetimi:** Adayları listeler; seçtiklerinizi (onay kutusuyla) engeller. IPv4 **ve** IPv6.
- **Çift doğrulama:** Engeli `ufw` listesinden ve çekirdek kurallarından okuyarak doğrular.
- **Açık bağlantıları kesme:** Engellenen IP'nin açık oturumlarını sonlandırır.
- **Kendinizi kilitlememe koruması:** Bağlandığınız IP ve bilinen IP'ler asla engellenmez. Kendi IP'niz belirlenemezse hiçbir şey yapılmaz.
- **Kapsamlı rapor:** Yetkili SSH anahtarları ve SSH ayarları, güvenlik duvarı kuralları, `fail2ban` durumu, açık oturumlar, dinleyen portlar, en çok CPU kullanan süreçler, cron görevleri, nginx istek özeti (şüpheli yol denemeleri dahil), son değişen dosyalar.
- **Dışa aktarma:** Bilinmeyen girişleri `TXT` veya `MD` olarak indirin.
- **Tablolu bölümlerde arama kutusu, daraltılabilir bölümler, yazdırma uyumlu çıktı.**
- **Demo modu:** Sunucunuz olmadan, örnek verilerle paneli deneyin.

## Kurulum

**Gereksinimler**

- Bilgisayarınızda **Python 3.9+** (Windows, Linux veya macOS; Python 3.14 ile test edilmiştir)
- İzlemek istediğiniz **Linux sunucuya SSH erişimi** (anahtar veya parola) ve `root` ya da güvenlik duvarını/logları okuyabilen bir hesap
- Sunucuda: `ufw` (+ `iptables`), `/var/log/auth.log` (veya `journald` / `journalctl`). Ayrıntılar için [Sınırlamalar](#sınırlamalar).

```bash
git clone https://github.com/muqo16/sunucu-guvenlik-paneli.git
cd sunucu-guvenlik-paneli
python -m pip install -r requirements.txt
```

**Başlatma**

| Sistem | Komut |
|---|---|
| Windows | `Paneli-Baslat.bat` dosyasına çift tıklayın |
| Linux / macOS | `sh paneli-baslat.sh` |
| Elle | `python panel.py` |

Panel `http://127.0.0.1:8787` adresinde açılır. Başka bir port için: `PANEL_PORT=9000 python panel.py`.

> **İlk bağlantı öncesi:** Panel, sunucunun kimliğini doğrulamak için bilgisayarınızdaki `~/.ssh/known_hosts` dosyasını kullanır ve **tanımadığı sunucuya bağlanmayı reddeder** (ortadaki adam saldırısına karşı). Yeni bir sunucu için önce terminalde bir kez `ssh kullanici@sunucu` ile bağlanıp parmak izini onaylayın.

## Kullanım

1. Paneli açın.
2. **Sunucu IP/alan adı, port ve kullanıcı adını** girin.
3. **Kimlik doğrulama** yöntemini seçin:
   - **SSH anahtarı:** özel anahtar dosyanızın yolu (örn. `~/.ssh/id_ed25519`).
   - **Parola:** yalnızca bu oturumda bellekte tutulur, diske yazılmaz.
4. **Taramayı başlat** düğmesine basın. Birkaç saniye içinde rapor ve "Engel yönetimi" kartı görünür.
5. Raporu sol menüden gezin. Her bölümde açıklama vardır; bir şeyin ne anlama geldiğini rapor kendisi anlatır.
6. **Engel yönetimi:**
   - **Engel durumunu kontrol et:** Her IP için "engelli", "kural var ama etkisiz (sıra yanlış)" veya "engelli değil" ve açık bağlantı sayısını gösterir. Salt okunurdur.
   - Engellenecek IP'leri işaretleyin, onay kutusunu işaretleyin, **Seçilileri engelle**'ye basın. Sonuç, doğrulama ve kesilen bağlantılar ekranda yazar.
7. **TXT indir / MD indir:** Bilinmeyen girişleri dosya olarak alın.

Her tarama raporu ayrıca `raporlar/` klasörüne HTML olarak kaydedilir.

## Demo modu

Sunucunuz yoksa ya da paneli denemek istiyorsanız:

```bash
python demo.py            # Windows için Demo-Baslat.bat
```

Demo, **hiçbir ağ bağlantısı kurmaz**. Örnek bir sunucu, örnek girişler ve bellekte çalışan sahte bir güvenlik duvarı kullanır. "Engelle" düğmesi yalnızca bu sahte güvenlik duvarını değiştirir. Demoda yalnızca belgeleme için ayrılmış örnek IP'ler kabul edilir, gerçek IP'ler asla.

Sadece örnek raporu bir dosyaya yazmak için: `python demo.py --rapor ornek.html`

## Yapılandırma

Kendi ayarlarınız depoya girmez (`.gitignore` ile dışarıda tutulur). Örnek dosyaları kopyalayıp düzenleyin:

| Dosya | Ne için | Nasıl oluşturulur |
|---|---|---|
| `bilinen-ip.txt` | Sizin IP'leriniz (ofis, ev, VPN). Bunlar "bilinen" sayılır ve asla engellenmez. | `bilinen-ip.example.txt` dosyasını kopyalayın |
| `bilinen-anahtar.txt` | Kendi SSH anahtarlarınızın parmak izleri (`SHA256:...`). Bu anahtarlarla gelen yeni IP'ler saldırı sayılmaz. | `bilinen-anahtar.example.txt` dosyasını kopyalayın |

Sunucuya şu an bağlandığınız IP **otomatik olarak bilinen** sayılır; ilk kullanımda dosya oluşturmanız gerekmez.

Parmak izinizi öğrenmek için: `ssh-keygen -lf ~/.ssh/id_ed25519.pub`

## Sunucuda çalıştırılan komutlar

Şeffaflık için tam liste. **Tarama sırasında yalnızca okuma yapılır:**

| Amaç | Komut |
|---|---|
| SSH girişleri | `/var/log/auth.log`, `auth.log.1`, `auth.log.*.gz` (yoksa `journalctl -u ssh -u sshd`) içindeki `sshd` satırları |
| Sunucu saati, bağlandığınız IP | `date`, `$SSH_CLIENT` |
| Oturumlar | `who -a`, `last` |
| Bağlantılar ve portlar | `ss -tn state established`, `ss -ltn` |
| Güvenlik duvarı | `ufw status numbered`, `iptables -S ufw-user-input`, `ip6tables -S ufw6-user-input` |
| fail2ban | `fail2ban-client status sshd` |
| SSH ayarları ve anahtarlar | `sshd -T`, `ssh-keygen -lf authorized_keys` |
| Süreçler ve zamanlanmış işler | `ps`, `crontab -l`, `/etc/cron.d` |
| Web sunucusu | `/var/log/nginx/*access.log` (son satırlar) |
| Son değişen dosyalar | `find` (`/root`, `/var/www`, `/etc/nginx`, `/etc/cron.d`) |

**Yalnızca siz onay verip "Seçilileri engelle"ye bastığınızda** şunlar çalışır: `ufw insert ... deny from <IP>` (gerekirse eski kuralı `ufw delete` ile silme) ve o IP'nin açık bağlantılarını kapatma (`ss -K`, `sshd` oturumları için süreç sonlandırma). Bunlar doğrulanmış (yalnızca IP içeren) değerlerle üretilir.

## Güvenlik tasarımı

- **Yalnızca yerel:** Panel sadece `127.0.0.1` üzerinde dinler; ağdan erişilemez. Aynı porta ikinci bir panel bağlanamaz.
- **İstek doğrulama:** Her API isteği sayfayla birlikte üretilen rastgele bir token ister; `Host` başlığı doğrulanır (başka web sitelerinin panele istek göndermesini ve DNS rebinding'i engeller).
- **Sunucu kimliği:** Bilinmeyen sunucu anahtarı (`known_hosts` dışında) reddedilir.
- **Parola/anahtar:** Diske yazılmaz, loglanmaz. Anahtar dosyanız yalnızca SSH bağlantısını kurmak için okunur.
- **Girdi doğrulama:** IP'ler katı biçimde doğrulanır; özel, yerel, link-local, çok noktaya yayın ve rezerve adresler engellenemez. Uzak betiğe yalnızca doğrulanmış değerler girer.
- **Kilitlenmeye karşı:** Bağlantı IP'niz ve bilinen IP'ler asla engellenmez. Kendi IP'niz belirlenemezse engelleme hiç yapılmaz.
- **Engelleme için açık onay:** Onay kutusu + onay penceresi gerekir; sunucuya hiçbir şey sormadan yazılmaz.
- **Hassas veri:** `raporlar/` klasörü sunucunuzun giriş kayıtlarını içerir; `.gitignore` ile depoya eklenmez. **Raporları paylaşmayın.**

## Sınırlamalar

- **Log kaynakları:** Girişler önce `/var/log/auth.log`, `auth.log.1` ve sıkıştırılmış `auth.log.*.gz` arşivlerinden okunur. `rsyslog` kurulu olmayan minimal sistemlerde bu dosyalar yoksa `journalctl -u ssh -u sshd` çıktısına otomatik geçilir. RHEL/CentOS gibi yalnızca `/var/log/secure` kullanan ve `journald` kapalı sistemlerde giriş bölümü boş kalır.
- **`ufw` + `iptables` gerekir.** `nftables`'a doğrudan yazılmış veya `firewalld` kullanan sistemlerde engelleme çalışmaz.
- **Yetki:** Güvenlik duvarını ve logları okumak/değiştirmek için genellikle `root` gerekir.
- **Sınıflandırma sezgiseldir.** "Bilinen anahtar" bir anahtarın çalınmadığı anlamına gelmez; anahtar sızdıysa saldırgan da "bilinen anahtar" olarak görünür. Şüphe varsa anahtarı değiştirin.
- **IPv6:** Engelleme IPv4 ve IPv6 adreslerini destekler, ancak yeni bir saldırgan adresi gelirse yeniden engellemeniz gerekir. SSH'yi IPv6'dan tamamen kapatmak sunucu ayarıdır; panel bunu yapmaz.
- **Engel mevcut bağlantıları kendiliğinden kesmez;** panel bunu engelleme sırasında ayrıca yapar. `ss -K` çekirdek desteği gerektirir; kesilemeyen bağlantı raporda "KESİLEMEDİ" olarak görünür.
- **Konum/kimlik bilgisi yoktur.** Panel IP'lerin coğrafi konumunu veya kime ait olduğunu dış servislerden sorgulamaz (gizlilik için bilerek).
- **Bu bir tehdit tespit sistemi (IDS) değildir.** Kayıtları ve ayarları gözden geçirmenize yardım eder; zararlı yazılım taraması yapmaz ve profesyonel izlemenin yerini tutmaz.
- Rapor, yalnızca eldeki kayıtların kapsadığı süreyi gösterir (rapor bunu not düşer).

## Testler

Gerçek bir sunucu gerekmez:

```bash
python tests/run_all.py
```

- `test_auth.py`: log ayrıştırma, tarih filtresi, yıl dönümü, çift sayım, anahtar sınıflandırma, `auth.log.*.gz` arşiv okuma ve `journalctl` yedeği
- `test_duvar.py`: ufw/iptables ayrıştırma, IPv4+IPv6 sıra mantığı, engel betiği (sahte ufw ile), bağlantı kesme, enjeksiyon koruması *(bash gerektirir; yoksa betik testleri atlanır)*
- `test_demo.py`: demo verisiyle uçtan uca akış ve HTTP güvenlik katmanı

## Sürüm notları

### v1.1.0
- **Döndürülmüş ve sıkıştırılmış `auth.log` desteği:** `/var/log/auth.log` ve `auth.log.1` yanında logrotate ile sıkıştırılmış `auth.log.*.gz` arşivleri de eskiden yeniye (`auth.log.10.gz` → `auth.log.2.gz`) açılarak taranır; birkaç gün önceki kaba kuvvet denemeleri ve girişler artık kaybolmaz.
- **`journald` (`journalctl`) desteği:** `rsyslog` kurulu olmayan minimal Debian/Ubuntu sunucularında `/var/log/auth.log` dosyası yoksa panel otomatik olarak `journalctl -u ssh -u sshd -o short-iso` çıktısını okur (`auth.log` varsa çift sayım olmaması için `journalctl` çalıştırılmaz).
- **OpenSSH 9.8+ uyumluluğu:** Yeni sürümlerdeki `sshd-session[...]` kayıt biçimi tanınır.
- **Kayıt kaynağı göstergesi:** Rapor üst bilgisinde ve TXT/MD dışa aktarmalarında kayıtların nereden okunduğu (`auth.log`, `auth.log + arşiv` veya `journald`) açıkça gösterilir.
- **Testler:** `auth.log.*.gz` sıralı okuma, `journalctl` yedeği ve `sshd-session` senaryoları `tests/test_auth.py` içine eklendi.

### v1.0.0
- İlk sürüm: yerel web paneli, salt okunur SSH güvenlik taraması, anahtar/IP sınıflandırması, sıra-güvenli `ufw` + çekirdek doğrulamalı IPv4/IPv6 engelleme, açık bağlantı kesme, TXT/MD dışa aktarma ve demo modu.

## Sorumluluk reddi

Bu yazılım **olduğu gibi** sunulur, herhangi bir garanti vermez. Güvenlik duvarı kuralı eklemek, yanlış kullanıldığında sunucunuza erişiminizi kesebilir. **Önemli sunucularda kullanmadan önce** yedek erişim yolunuz (hosting sağlayıcınızın konsolu gibi) olduğundan emin olun ve önce demo modunu deneyin. Yalnızca **kendinizin sahibi olduğu veya yetkili olduğunuz** sunucularda kullanın.

## Lisans

[MIT](LICENSE). Özgürce kullanabilir, değiştirebilir ve dağıtabilirsiniz.

---

## English summary

**Server Security Panel** is a local, Python-based web panel (Turkish UI) that audits a Linux server over SSH **without installing anything on it**. It shows who logged in from where and with which key, summarizes brute-force attempts, and lets you block IPs (IPv4 and IPv6) through `ufw`.

What makes it different:

- **Rule-order safe blocking.** `ufw` evaluates rules in order, so a block placed *after* the SSH `ALLOW` rule does nothing. The panel inserts blocks before it, fixes misordered rules, and verifies the result in **both** the `ufw` list and the real kernel rules (`iptables`/`ip6tables`) before reporting success.
- **Kicks open connections.** Established connections are accepted before the rule list, so a blocked IP keeps its session. The panel closes them and reports the result.
- **Dynamic-IP friendly.** Logins are classified by IP *and* by your known SSH key fingerprints ("new IP, known key" vs "unknown IP and key").
- **Safe by design.** Listens on `127.0.0.1` only, per-session token + `Host` check, strict `known_hosts` verification, passwords kept in memory only, never blocks your own IP, explicit confirmation for any write.

```bash
python -m pip install -r requirements.txt
python demo.py      # try it with sample data, no server needed
python panel.py     # real use: http://127.0.0.1:8787
```

Requires Python 3.9+ locally; the target server needs `ufw`, `iptables`, and either `/var/log/auth.log` (including rotated `.1` / `.gz` archives) or `systemd-journald` (`journalctl`). Licensed under MIT. Provided as is, without warranty; use only on servers you own or are authorized to manage.
