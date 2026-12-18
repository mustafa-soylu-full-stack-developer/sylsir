# SylSir v2 — RSA-4096 + AES-256-GCM Hibrit Sifreleme

> Hybrid encryption engine — RSA-4096 key exchange + AES-256-GCM data encryption

[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://python.org)
[![SYL](https://img.shields.io/badge/language-SYL-cyan.svg)](https://github.com/mustafa-soylu-full-stack-developer/syl)
[![Live](https://img.shields.io/badge/live-GitHub%20Pages-green.svg)](https://mustafa-soylu-full-stack-developer.github.io/sylsir/)

**[Canli Site / Live Site](https://mustafa-soylu-full-stack-developer.github.io/sylsir/)** — [GitHub](https://github.com/mustafa-soylu-full-stack-developer/sylsir) — [Issues](https://github.com/mustafa-soylu-full-stack-developer/sylsir/issues)

---

## Turkce

SylSir v2, RSA-4096 ile anahtar degisimini ve AES-256-GCM ile veri sifrelemeyi birlestiren hibrit sifreleme motorudur. Her sifrelemede benzersiz 12 byte nonce, AEAD (kimlik dogrulamali sifreleme), PSS-SHA512 dijital imza. Web Crypto API ile tarayicida da calisir.

### Ozellikler

- RSA-4096 anahtar cifti uretimi
- AES-256-GCM kimlik dogrulamali sifreleme
- PBKDF2-SHA256 parola tabanli anahtar turetme
- RSA-PSS-SHA512 dijital imza (512 byte)
- register_algorithm() ile ozel algoritma desteği
- Web Crypto API ile tarayicida calisir

### Kurulum

```bash
git clone https://github.com/mustafa-soylu-full-stack-developer/sylsir.git
cd sylsir
pip install cryptography
python -m unittest tests/test_sylsir_v2.py -v

# Kullanim:
from syl.sylsir_v2 import SylsirV2
priv, pub = SylsirV2.anahtar_uret(4096)
enc = SylsirV2(public_key=pub)
sifreli = enc.sifrele(b"Gizli veri")
dec = SylsirV2(private_key=priv)
acik = dec.coz(sifreli)
```

---

## English

SylSir v2 combines RSA-4096 key exchange with AES-256-GCM data encryption. Unique 12-byte nonce per encryption, AEAD, PSS-SHA512 digital signature. Also works in browser via Web Crypto API.

### Features

- RSA-4096 key pair generation
- AES-256-GCM authenticated encryption
- PBKDF2-SHA256 password-based key derivation
- RSA-PSS-SHA512 digital signature (512 bytes)
- Extensible via register_algorithm()
- Works in browser via Web Crypto API

---

## SYL Ekosistemi

Bu proje SYL programlama dili ekosistemi ile geliştirilmiştir.

| Modül | Aciklama |
|-------|----------|
| [SYL](https://github.com/mustafa-soylu-full-stack-developer/syl) | Iki dilli programlama dili (TR/EN) |
| [SylSir v2](https://github.com/mustafa-soylu-full-stack-developer/sylsir) | RSA-4096 + AES-256-GCM sifreleme |
| [SylDamga v2](https://github.com/mustafa-soylu-full-stack-developer/syldamga) | QR kod, steganografi, Orhun |
| [SylAmbar](https://github.com/mustafa-soylu-full-stack-developer/sylambar) | JSON belge veritabani |
| [SylOz](https://github.com/mustafa-soylu-full-stack-developer/syloz) | SHA-256/512/BLAKE2b ozet motoru |
| [SylGor](https://github.com/mustafa-soylu-full-stack-developer/sylgor) | .syl → HTML5 donusturucu |

---

## PWA — Cihazina Yukle / Install on Device

| Platform | Steps |
|----------|-------|
| Android | Chrome → menu → Add to Home Screen |
| iPhone/iPad | Safari → Share → Add to Home Screen |
| Windows/Mac | Chrome/Edge → address bar icon → Install |

Internetsiz calisir · Reklam yok · Veri toplanmaz · MIT lisansi

---

## Katki / Contributing

- [Oneri Gonder / Suggest an improvement](https://github.com/mustafa-soylu-full-stack-developer/sylsir/issues/new?template=suggestion.md)
- [Hata Bildir / Report a bug](https://github.com/mustafa-soylu-full-stack-developer/sylsir/issues/new?template=bug_report.md)
- Pull Request: `main` branch'ine gonderin, CI gecmeli

---

## Iletisim / Contact

[![GitHub](https://img.shields.io/badge/GitHub-mustafa-soylu-full-stack-developer-black.svg?logo=github)](https://github.com/mustafa-soylu-full-stack-developer)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Mustafa%20SOYLU-0077B5.svg?logo=linkedin)](https://www.linkedin.com/in/mustafa-soylu-full-stack-developer/)
[![X](https://img.shields.io/badge/X-mustafasoylu-black.svg?logo=x)](https://x.com/mustafasoylu)

---

<sub>Mustafa SOYLU tarafindan insanlik adina ucretsiz gelistirilmistir. / Developed free of charge by Mustafa SOYLU for the benefit of everyone.</sub>


---

## Browser / Tarayici Modulu

**[`src/browser/sylsir.browser.js`](src/browser/sylsir.browser.js)**

Web Crypto API (SubtleCrypto) uzerinde calisан tam ozellikli browser modulu.
Python implementasyonuyla ayni algoritmalar: RSA-4096 + AES-256-GCM + RSA-PSS-SHA512.

```html
<script src="sylsir.browser.js"></script>
<script>
  // RSA-4096 anahtar cifti uret
  const { privateKey, publicKey } = await SylSirBrowser.anahtarUret();

  // Veri sifrele
  const sifreli = await SylSirBrowser.sifrele("Gizli veri", publicKey);

  // Veri coz
  const acik = await SylSirBrowser.coz(sifreli, privateKey);

  // Sifre tabanli sifrele
  const enc = await SylSirBrowser.sifreSifrele("API key", "sifre123");
  const dec = await SylSirBrowser.sifreCoz(enc, "sifre123");
</script>
```

### Desteklenen Algoritmalar

| Islem | Algoritma |
|---|---|
| Hibrit Sifrele/Coz | RSA-4096-OAEP + AES-256-GCM |
| Dijital Imza | RSA-PSS-SHA512 |
| Sifre Tabanli | PBKDF2-SHA256 + AES-256-GCM |
| Hash | SHA-256 / SHA-512 |

### Gelistirme Notu

> Bu modul **aktif gelistirme asamasindadir**.
> Chrome, Firefox ve Safari yerlesik kripto kutuphanelerine
> henuz resmi entegrasyon yapilmamistir.
> Mevcut implementasyon **Web Crypto API** (SubtleCrypto) uzerinden calisir
> ve tum modern tarayicilarda desteklenir.
> Resmi tarayici/platform entegrasyonu icin basvurular
> program tamamlandiktan sonra yapilacaktir.

> This module is in **active development**.
> Not yet officially integrated into Chrome/Firefox/Safari built-in crypto libraries.
> Currently runs via the **Web Crypto API** (SubtleCrypto), supported in all modern browsers.
> Official browser/platform integration submissions will be made after program completion.
