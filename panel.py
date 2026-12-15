#!/usr/bin/env python3
"""
Sunucu güvenlik paneli (yerel web arayüzü).

Çalıştırma:
    python panel.py

Tarayıcıda http://127.0.0.1:8787 açılır. IP, port, kullanıcı ve SSH anahtarı
veya parola girerek sunucuyu tarayabilirsiniz.

Tarama SALT OKUNURDUR. Yazma işlemi yalnızca "Seçilileri engelle" ile ve onay kutusu
işaretlendiğinde yapılır: seçilen IP'ler ufw'ye SSH izninin ÖNÜNE eklenir ve doğrulanır.
Bilinen IP listesindekiler ve kendi bağlantı IP'niz asla engellenmez.

Güvenlik notları:
- Sunucu sadece 127.0.0.1 üzerinde dinler, dışarıdan erişilemez.
- Her istek, sayfayla birlikte üretilen bir token ile doğrulanır (başka sitelerin
  bu panele istek göndermesini engeller). Host başlığı da kontrol edilir.
- Parola sadece bellekte tutulur, diske yazılmaz, loglanmaz.
- Sunucu anahtarı (host key) bilinen sunucular listesinde yoksa bağlantı reddedilir.
- Tarama sırasında uzak tarafta sadece okuma komutları çalışır.
"""
import datetime as dt
import json
import os
import re
import secrets
import socket
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guvenlik_duvari as duvar  # noqa: E402
import rapor  # noqa: E402

PORT = int(os.environ.get("PANEL_PORT", "8787"))   # farklı port için: PANEL_PORT=9000
HOST_BIND = "127.0.0.1"
HERE = os.path.dirname(os.path.abspath(__file__))
RAPOR_KLASORU = os.path.join(HERE, "raporlar")
TOKEN = secrets.token_urlsafe(24)
GECERLI_HOST_BASLIKLARI = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
HOST_RE = re.compile(r"^[A-Za-z0-9.\-]{1,253}$")

# Son tarama sonucu: sadece bellekte tutulur (dışa aktarma için), diske yazılmaz.
SON = {"veri": None}

# Demo modu (demo.py açar): sunucuya bağlanılmaz, örnek verilerle çalışılır.
DEMO = False


def form_sayfasi() -> str:
    varsayilan_anahtar = "~/.ssh/id_ed25519"
    bilinen = "\n".join(sorted(rapor.bilinen_ipler()))
    demo_bandi = ('<div class="demo-bant">DEMO MODU: örnek verilerle çalışır, gerçek bir sunucuya bağlanmaz.</div>'
                  if DEMO else "")
    varsayilan_host = "203.0.113.10" if DEMO else ""
    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sunucu güvenlik paneli</title>
<style>{rapor.CSS}
.form-kart{{background:var(--kart);border:1px solid var(--cizgi);border-radius:16px;padding:22px 24px;box-shadow:0 1px 2px rgba(74,60,38,.05);}}
.izgara{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px 18px;margin-top:10px;}}
label{{display:block;font-size:12.5px;color:var(--soluk);margin-bottom:5px;}}
input,select,textarea{{width:100%;padding:10px 12px;border:1px solid var(--cizgi);border-radius:10px;background:#fffdf7;color:var(--metin);font:inherit;font-size:14px;}}
input:focus,select:focus,textarea:focus{{outline:2px solid #e8d9b8;}}
textarea{{min-height:90px;font-family:Consolas,monospace;font-size:12.5px;}}
.segment{{display:inline-flex;border:1px solid var(--cizgi);border-radius:10px;overflow:hidden;}}
.segment label{{margin:0;padding:9px 16px;cursor:pointer;color:var(--metin);background:#fffdf7;font-size:13.5px;}}
.segment input{{display:none;}}
.segment input:checked + span{{color:#fff;}}
.segment span{{display:inline-block;padding:0;}}
.segment label:has(input:checked){{background:var(--baslik);color:#fff;}}
.dugme{{background:var(--baslik);color:#fff;border:none;border-radius:12px;padding:12px 22px;font:inherit;font-size:15px;cursor:pointer;margin-top:18px;}}
.dugme:disabled{{opacity:.6;cursor:wait;}}
.hata{{background:var(--kirmizi-zemin);color:var(--kirmizi);border-radius:12px;padding:12px 16px;margin-top:16px;display:none;}}
.bilgi{{color:var(--soluk);font-size:12.5px;margin-top:8px;}}
.sonuc{{margin-top:22px;}}
iframe{{width:100%;height:82vh;border:1px solid var(--cizgi);border-radius:16px;background:var(--krem);}}
.gizle{{display:none;}}
#aday-govde td{{white-space:normal;max-width:none;}}
.demo-bant{{background:var(--sari-zemin);color:#6e5208;border:1px solid #e8d9a8;border-radius:12px;padding:10px 16px;margin-bottom:12px;font-size:13.5px;}}
input[type=checkbox]{{width:auto;padding:0;accent-color:var(--baslik);}}
.dugmeler{{display:flex;flex-wrap:wrap;gap:10px;margin-top:14px;}}
.dugmeler .dugme{{margin-top:0;padding:10px 18px;font-size:14px;}}
.dugme.ikincil{{background:#fffdf7;color:var(--baslik);border:1px solid var(--cizgi);}}
.dugme.tehlike{{background:var(--kirmizi);}}
.onay{{display:flex;gap:8px;align-items:center;color:var(--metin);font-size:13.5px;margin-top:14px;}}
.onay label{{margin:0;color:var(--metin);font-size:13.5px;}}
.etkili{{color:var(--yesil);font-weight:600;}} .etkisiz{{color:var(--kirmizi);font-weight:600;}} .yok{{color:var(--soluk);}}
.mesaj{{margin-top:12px;font-size:13.5px;white-space:pre-line;}}
.mesaj.iyi{{color:var(--yesil);}} .mesaj.kotu{{color:var(--kirmizi);}}
</style></head>
<body>
<div class="yerlesim" style="grid-template-columns:1fr;max-width:1180px">
  <main>
    {demo_bandi}
    <div class="ust-kart">
      <h1>Sunucu güvenlik paneli</h1>
      <div class="ust">Sunucunuza SSH ile bağlanır, güvenlik kayıtlarını okur ve rapor üretir. Tarama salt okunurdur; sunucuda yalnızca siz onaylayıp "Engelle"ye bastığınızda güvenlik duvarı kuralı eklenir.</div>
    </div>

    <form id="form" class="form-kart" autocomplete="off" style="margin-top:16px">
      <div class="izgara">
        <div><label for="host">Sunucu IP veya alan adı</label>
          <input id="host" name="host" required placeholder="örn. 203.0.113.10 veya sunucu.ornek.com" value="{varsayilan_host}"></div>
        <div><label for="port">SSH portu</label>
          <input id="port" name="port" type="number" min="1" max="65535" value="22"></div>
        <div><label for="kullanici">Kullanıcı adı</label>
          <input id="kullanici" name="kullanici" required value="root"></div>
        <div><label for="gun">Taranacak gün (1–30)</label>
          <input id="gun" name="gun" type="number" min="1" max="30" value="7"></div>
      </div>

      <div style="margin-top:18px">
        <label>Kimlik doğrulama</label>
        <div class="segment">
          <label><input type="radio" name="yontem" value="anahtar" checked><span>SSH anahtarı</span></label>
          <label><input type="radio" name="yontem" value="parola"><span>Parola</span></label>
        </div>
      </div>

      <div id="anahtar-alan" class="izgara" style="margin-top:14px">
        <div style="grid-column:1/-1"><label for="anahtar">Özel anahtar dosyası (tam yol)</label>
          <input id="anahtar" name="anahtar" value="{e_attr(varsayilan_anahtar)}"></div>
      </div>
      <div id="parola-alan" class="izgara gizle" style="margin-top:14px">
        <div style="grid-column:1/-1"><label for="parola">Parola (yalnızca bu oturumda, diske yazılmaz)</label>
          <input id="parola" name="parola" type="password" autocomplete="new-password"></div>
      </div>

      <div style="margin-top:18px">
        <label for="bilinen">Bilinen IP listesi (bilinen-ip.txt dosyasından; buradan değiştirmek için dosyayı düzenleyin)</label>
        <textarea id="bilinen" disabled placeholder="Liste boş. Sunucuya bağlandığınız IP otomatik tanınır. Diğer IP'leriniz için bilinen-ip.example.txt dosyasını bilinen-ip.txt olarak kopyalayıp düzenleyin.">{e_text(bilinen)}</textarea>
      </div>

      <button class="dugme" id="dugme" type="submit">Taramayı başlat</button>
      <div class="bilgi">Tarama birkaç saniye sürebilir. Parola veya anahtar diske kaydedilmez; parola yalnızca bu sayfa açık kaldığı sürece alanda durur (engelleme ve kontrol için tekrar kullanılır).</div>
      <div id="hata" class="hata"></div>
    </form>

    <div id="engel-kart" class="form-kart gizle" style="margin-top:16px">
      <h2 style="margin:0 0 4px">Engel yönetimi</h2>
      <p class="aciklama">Bilinmeyen IP'den giriş yapanlar ve çok deneme yapan IP'ler. "Engelle", kuralı güvenlik duvarının EN BAŞINA (SSH izninden önce) ekler ve sonucu sunucudan okuyarak doğrular. Eski ve sırası yanlış bir kural varsa onu da düzeltir.</p>
      <div class="tablo-kap"><table>
        <thead><tr><th><input type="checkbox" id="hepsi" title="Hepsini seç"></th><th>IP</th><th>Neden</th><th>Engel durumu</th></tr></thead>
        <tbody id="aday-govde"></tbody>
      </table></div>
      <div class="onay"><input type="checkbox" id="onay"><label for="onay">Seçili IP'leri sunucunun güvenlik duvarına eklemeyi onaylıyorum</label></div>
      <div class="dugmeler">
        <button type="button" class="dugme ikincil" id="btn-durum">Engel durumunu kontrol et</button>
        <button type="button" class="dugme tehlike" id="btn-engelle">Seçilileri engelle</button>
        <button type="button" class="dugme ikincil" id="btn-txt">TXT indir</button>
        <button type="button" class="dugme ikincil" id="btn-md">MD indir</button>
      </div>
      <div id="engel-mesaj" class="mesaj"></div>
    </div>

    <div id="sonuc" class="sonuc gizle">
      <iframe id="rapor-cerceve" title="Güvenlik raporu"></iframe>
    </div>
  </main>
</div>
<script>
const TOKEN = {json.dumps(TOKEN)};
const DEMO = {json.dumps(DEMO)};
const form = document.getElementById('form');
const dugme = document.getElementById('dugme');
const hataKutu = document.getElementById('hata');
const parolaAlan = document.getElementById('parola-alan');
const anahtarAlan = document.getElementById('anahtar-alan');

document.querySelectorAll('input[name=yontem]').forEach(r => r.addEventListener('change', () => {{
  const parola = document.querySelector('input[name=yontem]:checked').value === 'parola';
  parolaAlan.classList.toggle('gizle', !parola);
  anahtarAlan.classList.toggle('gizle', parola);
}}));

form.addEventListener('submit', async (ev) => {{
  ev.preventDefault();
  hataKutu.style.display = 'none';
  dugme.disabled = true; dugme.textContent = 'Taranıyor…';
  const veri = Object.fromEntries(new FormData(form).entries());
  veri.yontem = document.querySelector('input[name=yontem]:checked').value;
  try {{
    const yanit = await fetch('/api/tara', {{
      method: 'POST',
      headers: {{'Content-Type': 'application/json', 'X-Token': TOKEN}},
      body: JSON.stringify(veri),
    }});
    const json = await yanit.json();
    if (!json.ok) throw new Error(json.hata || 'Bilinmeyen hata');
    document.getElementById('rapor-cerceve').srcdoc = json.html;
    adaylariCiz(json.adaylar || []);
    document.getElementById('sonuc').classList.remove('gizle');
    if (!(DEMO && location.hash === '#otomatik')) document.getElementById('sonuc').scrollIntoView({{behavior: 'smooth'}});
  }} catch (hata) {{
    hataKutu.textContent = hata.message;
    hataKutu.style.display = 'block';
  }} finally {{
    dugme.disabled = false; dugme.textContent = 'Taramayı başlat';
  }}
}});

// ---- Engel yönetimi ----
const govde = document.getElementById('aday-govde');
const engelMesaj = document.getElementById('engel-mesaj');
const engelKart = document.getElementById('engel-kart');

function baglantiVerisi() {{
  const v = Object.fromEntries(new FormData(form).entries());
  v.yontem = document.querySelector('input[name=yontem]:checked').value;
  return v;
}}

async function api(yol, istek) {{
  const yanit = await fetch(yol, {{
    method: 'POST',
    headers: {{'Content-Type': 'application/json', 'X-Token': TOKEN}},
    body: JSON.stringify(istek),
  }});
  const sonuc = await yanit.json();
  if (!sonuc.ok) throw new Error(sonuc.hata || 'Bilinmeyen hata');
  return sonuc;
}}

function mesaj(metin, tur) {{
  engelMesaj.textContent = metin;
  engelMesaj.className = 'mesaj' + (tur ? ' ' + tur : '');
}}

function adaylariCiz(adaylar) {{
  govde.textContent = '';
  engelKart.classList.remove('gizle');
  document.getElementById('hepsi').checked = false;
  if (adaylar.length) {{ mesaj('', ''); }}
  else {{ mesaj("Engellenecek aday IP bulunamadı: bilinmeyen IP'den giriş veya çok deneme yapan IP yok.", 'iyi'); }}
  adaylar.forEach(a => {{
    const tr = document.createElement('tr');
    const c1 = document.createElement('td');
    const cb = document.createElement('input');
    cb.type = 'checkbox'; cb.value = a.ip; cb.className = 'aday-sec'; cb.checked = !!a.root;
    c1.appendChild(cb);
    const c2 = document.createElement('td'); c2.textContent = a.ip;
    const c3 = document.createElement('td'); c3.textContent = a.neden;
    const c4 = document.createElement('td'); c4.textContent = 'Henüz kontrol edilmedi'; c4.dataset.ip = a.ip; c4.className = 'yok';
    tr.append(c1, c2, c3, c4);
    govde.appendChild(tr);
  }});
}}

function tumIpler() {{ return [...govde.querySelectorAll('.aday-sec')].map(c => c.value); }}
function seciliIpler() {{ return [...govde.querySelectorAll('.aday-sec:checked')].map(c => c.value); }}

function durumuYaz(durum) {{
  govde.querySelectorAll('td[data-ip]').forEach(td => {{
    const d = durum[td.dataset.ip];
    if (!d) return;
    if (d.durum === 'etkili') {{
      td.textContent = 'ENGELLİ (kural ' + d.kural_no + ', SSH izninden önce; ' + (d.kernel === 'etkili' ? 'çekirdek doğrulandı' : 'çekirdek okunamadı') + ')'; td.className = d.kernel === 'etkili' ? 'etkili' : 'etkisiz';
    }} else if (d.durum === 'etkisiz') {{
      td.textContent = 'KURAL VAR AMA ETKİSİZ (ufw kural ' + d.kural_no + ', çekirdek: ' + d.kernel + '): trafik hâlâ girebilir'; td.className = 'etkisiz';
    }} else {{
      td.textContent = 'Engelli değil'; td.className = 'yok';
    }}
    if (d.baglanti > 0) {{
      td.textContent += ' | AÇIK BAĞLANTI: ' + d.baglanti + " (engel mevcut bağlantıyı kesmez; 'Seçilileri engelle' ile kesilir)";
      td.className = 'etkisiz';
    }}
  }});
}}

async function isle(btn, is) {{
  const eski = btn.textContent;
  btn.disabled = true; btn.textContent = 'Çalışıyor…';
  try {{ await is(); }}
  catch (h) {{ mesaj(h.message, 'kotu'); }}
  finally {{ btn.disabled = false; btn.textContent = eski; }}
}}

document.getElementById('hepsi').addEventListener('change', ev => {{
  govde.querySelectorAll('.aday-sec').forEach(c => {{ c.checked = ev.target.checked; }});
}});

document.getElementById('btn-durum').addEventListener('click', ev => isle(ev.target, async () => {{
  const ipler = tumIpler();
  if (!ipler.length) return mesaj('Kontrol edilecek IP yok.', 'kotu');
  const s = await api('/api/durum', {{...baglantiVerisi(), ipler}});
  durumuYaz(s.durum);
  const degerler = Object.values(s.durum);
  const etkisiz = degerler.filter(d => d.durum === 'etkisiz').length;
  const yok = degerler.filter(d => d.durum === 'yok').length;
  if (etkisiz || yok) {{
    mesaj(yok + ' IP engelli değil, ' + etkisiz + " IP için kural var ama ETKİSİZ. 'Seçilileri engelle' ile düzeltebilirsiniz.", 'kotu');
  }} else {{
    mesaj("Listedeki tüm IP'ler etkili şekilde engelli.", 'iyi');
  }}
}}));

document.getElementById('btn-engelle').addEventListener('click', ev => isle(ev.target, async () => {{
  const ipler = seciliIpler();
  if (!ipler.length) return mesaj("Önce engellenecek IP'leri seçin.", 'kotu');
  if (!document.getElementById('onay').checked) return mesaj('Onay kutusunu işaretleyin.', 'kotu');
  if (!confirm(ipler.length + " IP sunucunun güvenlik duvarına eklenecek:\\n\\n" + ipler.join("\\n") + "\\n\\nDevam edilsin mi?")) return;
  const s = await api('/api/engelle', {{...baglantiVerisi(), ipler, onay: true}});
  durumuYaz(s.durum);
  const etiket = {{ENGELLENDI: 'Engellendi', ZATEN: 'Zaten engelliydi', ATLANDI: "Atlandı (kendi bağlantı IP'niz)", HATA: 'HATA'}};
  const satirlar = s.olaylar.map(o => (etiket[o.sonuc] || o.sonuc) + ': ' + o.ip +
    (o.sonuc === 'HATA' ? ' (' + o['not'] + ')' : (o.sonuc === 'ATLANDI' ? '' : (o.dogrulandi ? ' [doğrulandı]' : ' [DOĞRULANAMADI]'))));
  if (s.korunan.length) satirlar.push("Bilinen IP olduğu için engellenmedi: " + s.korunan.join(', '));
  let kesilemeyen = false;
  Object.entries(s.baglantilar || {{}}).forEach(([ip, b]) => {{
    if (b.once > 0) {{
      const kalan = b.sonra === null ? '?' : b.sonra;
      satirlar.push('Açık bağlantı: ' + ip + ': ' + b.once + ' bağlantı vardı, ' + (b.sonra === 0 ? 'hepsi kesildi' : kalan + ' tanesi KESİLEMEDİ'));
      if (b.sonra !== 0) kesilemeyen = true;
    }}
  }});
  const sorun = kesilemeyen || s.olaylar.some(o => o.sonuc === 'HATA' || (['ENGELLENDI', 'ZATEN'].includes(o.sonuc) && !o.dogrulandi));
  mesaj(satirlar.join("\\n"), sorun ? 'kotu' : 'iyi');
}}));

function indir(bicim) {{
  return ev => isle(ev.target, async () => {{
    const s = await api('/api/disa-aktar', {{bicim}});
    const blob = new Blob([s.icerik], {{type: 'text/plain;charset=utf-8'}});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = s.ad;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    mesaj(s.ad + ' indirildi.', 'iyi');
  }});
}}
document.getElementById('btn-txt').addEventListener('click', indir('txt'));
document.getElementById('btn-md').addEventListener('click', indir('md'));

// Demo: adres sonuna #otomatik eklenirse tarama ve durum kontrolü kendiliğinden çalışır (ekran görüntüsü için).
if (DEMO && location.hash === '#otomatik') {{
  (async () => {{
    form.requestSubmit();
    for (let i = 0; i < 100 && engelKart.classList.contains('gizle'); i++) await new Promise(r => setTimeout(r, 100));
    document.getElementById('btn-durum').click();
  }})();
}}
</script>
</body></html>"""


def e_attr(s: str) -> str:
    import html
    return html.escape(s, quote=True)


def e_text(s: str) -> str:
    import html
    return html.escape(s)


def baglanti_dogrula(girdi: dict):
    """(parametreler, hata) döner. parametreler: host, port, kullanici, anahtar, parola."""
    host = str(girdi.get("host", "")).strip()
    if not HOST_RE.match(host):
        return None, "Sunucu adresi geçersiz."
    try:
        port = int(girdi.get("port") or 22)
    except (TypeError, ValueError):
        return None, "Port sayı olmalı."
    if not 1 <= port <= 65535:
        return None, "Port 1–65535 aralığında olmalı."
    kullanici = str(girdi.get("kullanici", "")).strip()
    if not re.match(r"^[A-Za-z0-9._\-]{1,64}$", kullanici):
        return None, "Kullanıcı adı geçersiz."

    yontem = girdi.get("yontem", "anahtar")
    anahtar, parola = "", ""
    if yontem == "anahtar":
        anahtar = os.path.expanduser(str(girdi.get("anahtar", "")).strip())
        if not anahtar or (not DEMO and not os.path.isfile(anahtar)):
            return None, "Anahtar dosyası bulunamadı."
    elif yontem == "parola":
        parola = str(girdi.get("parola", ""))
        if not parola:
            return None, "Parola boş olamaz."
    else:
        return None, "Kimlik doğrulama yöntemi geçersiz."
    return {"host": host, "port": port, "kullanici": kullanici, "anahtar": anahtar, "parola": parola}, None


def baglanti_hatasi(hata: Exception) -> str:
    """Bağlantı istisnasını kullanıcıya anlaşılır bir mesaja çevirir (parola içermez)."""
    mesaj = str(hata)
    if "Authentication" in mesaj or "authentication" in mesaj:
        return "Kimlik doğrulama başarısız. Kullanıcı adı, parola veya anahtar hatalı."
    if isinstance(hata, socket.timeout) or "timed out" in mesaj.lower():
        return "Sunucuya bağlanılamadı (zaman aşımı). IP, port ve güvenlik duvarını kontrol edin."
    if "known_hosts" in mesaj:
        return mesaj
    return f"Bağlantı hatası: {mesaj[:300]}"


def aday_ipler(veri: dict) -> list:
    """Engel adayları: IP'si de anahtarı da tanınmayan girişler ve çok deneme yapanlar (genel IPv4).

    Sizin anahtarınızla gelen yeni IP'ler (ev interneti dinamik IP'si) aday SAYILMAZ.
    """
    bilinen = veri["bilinen"]
    bilinen_anahtar = veri.get("bilinen_anahtar", set())
    adaylar = {}
    for g in veri["giris"]:
        ip = g["ip"]
        if rapor.giris_sinifi(g, bilinen, bilinen_anahtar) != "taninmayan":
            continue
        a = adaylar.setdefault(ip, {"ip": ip, "giris": 0, "root": False, "deneme": 0})
        a["giris"] += 1
        a["root"] = a["root"] or g["kullanici"] == "root"
    for ip, n in veri["ip_basarisiz"].most_common(30):
        if ip in bilinen or n < 20:
            continue
        a = adaylar.setdefault(ip, {"ip": ip, "giris": 0, "root": False, "deneme": 0})
        a["deneme"] = n
    sonuc = []
    for ip, a in adaylar.items():
        if not duvar.ip_dogrula(ip):
            continue
        nedenler = []
        if a["giris"]:
            nedenler.append(f"Bilinmeyen IP'den {'ROOT ' if a['root'] else ''}giriş ({a['giris']})")
        if a["deneme"]:
            nedenler.append(f"Kaba kuvvet ({a['deneme']} deneme)")
        a["neden"] = ", ".join(nedenler)
        sonuc.append(a)
    sonuc.sort(key=lambda a: (not a["root"], -a["giris"], -a["deneme"]))
    return sonuc[:duvar.MAX_IP]


def tara(girdi: dict) -> dict:
    p, hata = baglanti_dogrula(girdi)
    if hata:
        return {"ok": False, "hata": hata}
    try:
        gun = int(girdi.get("gun") or 7)
    except (TypeError, ValueError):
        return {"ok": False, "hata": "Gün sayı olmalı."}
    if not 1 <= gun <= 30:
        return {"ok": False, "hata": "Gün 1–30 aralığında olmalı."}

    try:
        ham = rapor.uzak_paramiko(p["host"], p["port"], p["kullanici"], anahtar=p["anahtar"], parola=p["parola"])
    except Exception as hata:  # noqa: BLE001 - kullaniciya anlasilir mesaj
        return {"ok": False, "hata": baglanti_hatasi(hata)}

    veri = rapor.veri_hazirla(ham, p["host"], gun, rapor.bilinen_ipler())
    SON["veri"] = veri
    sayfa = rapor.html_uret(veri)

    os.makedirs(RAPOR_KLASORU, exist_ok=True)
    dosya = os.path.join(RAPOR_KLASORU,
                         f"rapor-{p['host']}-{veri['zaman'].replace(':', '').replace(' ', '-')}.html")
    with open(dosya, "w", encoding="utf-8") as f:
        f.write(sayfa)
    return {"ok": True, "html": sayfa, "dosya": dosya, "adaylar": aday_ipler(veri)}


def ip_listesi_al(girdi: dict):
    """(temiz_ipler, hata). Sadece engellenebilir genel IPv4 kabul edilir."""
    ham = girdi.get("ipler")
    if not isinstance(ham, list) or not ham or len(ham) > duvar.MAX_IP:
        return None, f"IP listesi geçersiz (1–{duvar.MAX_IP} adet olmalı)."
    temiz = []
    for x in ham:
        ip = duvar.ip_dogrula(x)
        if not ip:
            return None, "Listede geçersiz veya engellenemeyen (özel/yerel) bir IP var."
        if ip not in temiz:
            temiz.append(ip)
    return temiz, None


def _sayi(metin: str):
    """Betikten gelen sayıyı güvenle int'e çevirir; olmazsa None."""
    try:
        return int(metin)
    except (TypeError, ValueError):
        return None


def durum_sorgula(girdi: dict) -> dict:
    """IP'lerin güvenlik duvarında engelli olup olmadığını (ve engelin ETKİLİ olup olmadığını) okur."""
    p, hata = baglanti_dogrula(girdi)
    if hata:
        return {"ok": False, "hata": hata}
    ipler, hata = ip_listesi_al(girdi)
    if hata:
        return {"ok": False, "hata": hata}
    try:
        cikti, _ = rapor.uzak_betik(p["host"], p["port"], p["kullanici"], duvar.durum_betigi(ipler),
                                    anahtar=p["anahtar"], parola=p["parola"])
    except Exception as hata:  # noqa: BLE001
        return {"ok": False, "hata": baglanti_hatasi(hata)}
    olaylar, ufw_metni, kernel_metni = duvar.engel_sonucu_ayristir(cikti)
    if "Status: active" not in ufw_metni:
        return {"ok": False, "hata": "ufw okunamadı veya etkin değil (root yetkisi gerekir)."}
    durum = duvar.birlesik_durum(ufw_metni, kernel_metni, ipler)
    for o in olaylar:
        if o["sonuc"] == "BAGLANTI" and o["ip"] in durum:
            durum[o["ip"]]["baglanti"] = _sayi(o["not"].split()[0] if o["not"].split() else "")
    return {"ok": True, "durum": durum}


def engelle(girdi: dict) -> dict:
    """Seçilen IP'leri ufw'ye SSH izninin önüne ekler ve sonucu doğrular."""
    if girdi.get("onay") is not True:
        return {"ok": False, "hata": "Onay kutusunu işaretlemeden engelleme yapılmaz."}
    p, hata = baglanti_dogrula(girdi)
    if hata:
        return {"ok": False, "hata": hata}
    ipler, hata = ip_listesi_al(girdi)
    if hata:
        return {"ok": False, "hata": hata}
    bilinen = rapor.bilinen_ipler()
    korunan = [ip for ip in ipler if ip in bilinen]
    ipler = [ip for ip in ipler if ip not in bilinen]
    if not ipler:
        return {"ok": False, "hata": "Engellenecek IP kalmadı (bilinen IP'ler asla engellenmez)."}

    betik = duvar.engel_betigi(ipler, dt.date.today().strftime("%Y%m%d"))
    try:
        cikti, kod = rapor.uzak_betik(p["host"], p["port"], p["kullanici"], betik,
                                      anahtar=p["anahtar"], parola=p["parola"])
    except Exception as hata:  # noqa: BLE001
        return {"ok": False, "hata": baglanti_hatasi(hata)}
    if kod == 3:
        return {"ok": False, "hata": "Kendi bağlantı IP'niz belirlenemedi; güvenlik için hiçbir şey engellenmedi."}

    tum_olaylar, ufw_metni, kernel_metni = duvar.engel_sonucu_ayristir(cikti)
    # Açık bağlantı bilgisi ayrı tutulur: {ip: {"once": n, "sonra": n}}
    baglantilar = {}
    for o in tum_olaylar:
        if o["sonuc"] == "BAGLANTI":
            sayilar = o["not"].split()
            if len(sayilar) == 2:
                baglantilar[o["ip"]] = {"once": _sayi(sayilar[0]), "sonra": _sayi(sayilar[1])}
    olaylar = [o for o in tum_olaylar if o["sonuc"] != "BAGLANTI"]
    if not olaylar:
        return {"ok": False, "hata": "Sunucudan beklenen yanıt alınamadı. Hiçbir sonuç doğrulanamadı."}
    durum = duvar.birlesik_durum(ufw_metni, kernel_metni, ipler) if ufw_metni else {}
    for o in olaylar:
        # "Engellendi" yalnızca iki kontrol de geçerse doğrulanır: ufw listesinde SSH izninden önce
        # VE çekirdekteki gerçek kurallarda ilk ACCEPT'ten önce. Çekirdek okunamazsa doğrulanmış sayılmaz.
        d = durum.get(o["ip"], {})
        o["dogrulandi"] = (o["sonuc"] in ("ENGELLENDI", "ZATEN")
                           and d.get("durum") == "etkili" and d.get("kernel") == "etkili")
    return {"ok": True, "olaylar": olaylar, "durum": durum, "korunan": korunan, "baglantilar": baglantilar}


def _hucre(x) -> str:
    return str(x).replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def disa_aktar_metni(veri: dict, bicim: str) -> str:
    """Son taramada bilinen IP listesinin dışında kalan girişleri TXT veya MD olarak üretir.

    Üç grup: IP ve anahtar tanınmayanlar (root olanlar ayrıca), ve 'yeni IP ama sizin anahtarınız'.
    """
    bilinen = veri["bilinen"]
    bilinen_anahtar = veri.get("bilinen_anahtar", set())
    siniflar = [(g, rapor.giris_sinifi(g, bilinen, bilinen_anahtar)) for g in veri["giris"]]
    taninmayan = [g for g, s in siniflar if s == "taninmayan"]
    yeni_ip = [g for g, s in siniflar if s == "yeni_ip"]
    root = [g for g in taninmayan if g["kullanici"] == "root"]
    alanlar = ["zaman", "kullanici", "ip", "port", "yontem", "anahtar"]
    kaynak = veri.get("auth_kaynak", "auth.log")
    if bicim == "md":
        def tablo_md(kayitlar):
            s = ["| Zaman | Kullanıcı | IP | Port | Yöntem | Anahtar parmak izi |", "|---|---|---|---|---|---|"]
            s += ["| " + " | ".join(_hucre(g[a]) for a in alanlar) + " |" for g in kayitlar]
            return s if kayitlar else ["Kayıt yok."]
        satirlar = [f"# Bilinmeyen IP girişleri - {veri['host']}", "",
                    f"- Oluşturma: {veri['zaman']} (son {veri['gun']} gün, {kaynak})",
                    f"- Bilinen IP listesi: {', '.join(sorted(bilinen)) or '-'}",
                    f"- Bilinen anahtar sayısı: {len(bilinen_anahtar)}", "",
                    f"## 1. IP ve anahtarı tanınmayan root girişi ({len(root)} kayıt)", ""] + tablo_md(root) + [
                    "", f"## 2. IP ve anahtarı tanınmayan tüm başarılı girişler ({len(taninmayan)} kayıt)", ""
                    ] + tablo_md(taninmayan) + [
                    "", f"## 3. Yeni IP, bilinen anahtar ({len(yeni_ip)} kayıt)", "",
                    "Genellikle ev interneti gibi dinamik IP değişimidir; anahtar sizin olduğu için saldırı değil, bilgi amaçlıdır.",
                    ""] + tablo_md(yeni_ip)
    else:
        satirlar = [f"BILINMEYEN IP GIRISLERI - {veri['host']}",
                    f"Olusturma: {veri['zaman']} | Kapsam: son {veri['gun']} gun ({kaynak})", "",
                    f"1) IP VE ANAHTARI TANINMAYAN ROOT GIRISI ({len(root)} kayit)"]
        satirlar += [" | ".join(_hucre(g[a]) for a in alanlar) for g in root] or ["Yok"]
        satirlar += ["", f"2) IP VE ANAHTARI TANINMAYAN TUM BASARILI GIRISLER ({len(taninmayan)} kayit)"]
        satirlar += [" | ".join(_hucre(g[a]) for a in alanlar) for g in taninmayan] or ["Yok"]
        satirlar += ["", f"3) YENI IP, BILINEN ANAHTAR ({len(yeni_ip)} kayit) - genellikle dinamik IP degisimi, bilgi amacli"]
        satirlar += [" | ".join(_hucre(g[a]) for a in alanlar) for g in yeni_ip] or ["Yok"]
        satirlar += ["", "Sutunlar: zaman | kullanici | ip | port | yontem | anahtar parmak izi",
                     "Bilinen IP listesi: " + (", ".join(sorted(bilinen)) or "-")]
    return "\n".join(satirlar) + "\n"


def disa_aktar(girdi: dict) -> dict:
    veri = SON["veri"]
    if not veri:
        return {"ok": False, "hata": "Önce bir tarama yapın."}
    bicim = girdi.get("bicim")
    if bicim not in ("txt", "md"):
        return {"ok": False, "hata": "Biçim txt veya md olmalı."}
    ad = f"bilinmeyen-girisler-{dt.datetime.now():%Y%m%d-%H%M}.{bicim}"
    return {"ok": True, "ad": ad, "icerik": disa_aktar_metni(veri, bicim)}


ROTALAR = {"/api/tara": tara, "/api/durum": durum_sorgula, "/api/engelle": engelle,
           "/api/disa-aktar": disa_aktar}


class Isleyici(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # Loglarda parola/token olmasin diye sessiz
        return

    def _gonder(self, kod, icerik: bytes, tur="text/html; charset=utf-8"):
        self.send_response(kod)
        self.send_header("Content-Type", tur)
        self.send_header("Content-Length", str(len(icerik)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-src 'self' blob: data:; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(icerik)

    def _host_gecerli(self) -> bool:
        return self.headers.get("Host", "") in GECERLI_HOST_BASLIKLARI

    def do_GET(self):
        if not self._host_gecerli():
            return self._gonder(403, b"Forbidden")
        if self.path in ("/", "/index.html"):
            return self._gonder(200, form_sayfasi().encode("utf-8"))
        return self._gonder(404, b"Not found", "text/plain; charset=utf-8")

    def do_POST(self):
        if not self._host_gecerli() or self.headers.get("X-Token", "") != TOKEN:
            return self._gonder(403, json.dumps({"ok": False, "hata": "Yetkisiz istek."}).encode("utf-8"),
                                "application/json; charset=utf-8")
        islev = ROTALAR.get(self.path)
        if islev is None:
            return self._gonder(404, b"Not found", "text/plain; charset=utf-8")
        try:
            uzunluk = int(self.headers.get("Content-Length", "0"))
            if not 0 < uzunluk <= 20000:
                raise ValueError("boyut")
            girdi = json.loads(self.rfile.read(uzunluk).decode("utf-8"))
            if not isinstance(girdi, dict):
                raise ValueError("govde")
        except Exception:
            return self._gonder(400, json.dumps({"ok": False, "hata": "İstek okunamadı."}).encode("utf-8"),
                                "application/json; charset=utf-8")
        try:
            sonuc = islev(girdi)
        except Exception as hata:  # noqa: BLE001 - ayrintiyi (parola icerebilir) istemciye/loga yazma
            print(f"[hata] {self.path}: {type(hata).__name__}")
            sonuc = {"ok": False, "hata": "Beklenmeyen bir hata oluştu."}
        return self._gonder(200, json.dumps(sonuc, ensure_ascii=False).encode("utf-8"),
                            "application/json; charset=utf-8")


class TekSunucu(HTTPServer):
    """Aynı porta ikinci bir panelin bağlanmasını engeller.

    HTTPServer varsayılan olarak SO_REUSEADDR kullanır; Windows'ta bu, aynı porta birden fazla
    sunucunun bağlanmasına izin verir (iki panel çalışır, istekler karışır). Kapatıyoruz.
    """
    allow_reuse_address = False


def main():
    for akim in (sys.stdout, sys.stderr):    # Türkçe karakterler eski konsol kodlamalarında hata vermesin
        try:
            akim.reconfigure(errors="replace")
        except Exception:
            pass
    url = f"http://127.0.0.1:{PORT}/"
    try:
        sunucu = TekSunucu((HOST_BIND, PORT), Isleyici)
    except OSError:
        print(f"Port {PORT} kullanımda: panel zaten çalışıyor olabilir. Tarayıcıda açılıyor: {url}")
        try:
            webbrowser.open(url)
        except Exception:
            pass
        return
    print(f"Güvenlik paneli çalışıyor: {url}")
    print("Durdurmak için Ctrl+C.")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        sunucu.serve_forever()
    except KeyboardInterrupt:
        print("\nKapatıldı.")
    finally:
        sunucu.server_close()


if __name__ == "__main__":
    main()
