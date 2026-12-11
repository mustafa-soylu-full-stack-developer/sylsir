# 🛡 SylSir — AES-256-GCM Encryption Engine

[![License](https://img.shields.io/badge/license-MIT-green)](#) [![AES-256-GCM](https://img.shields.io/badge/AES--256--GCM-enabled-teal)](#) [![Python](https://img.shields.io/badge/python-3.11%2B-blue)](#)

> **[🌐 Canlı Site / Live Site](https://mustafa-soylu-full-stack-developer.github.io/sylsir/)** · [GitHub](https://github.com/mustafa-soylu-full-stack-developer/sylsir) · [Issues](https://github.com/mustafa-soylu-full-stack-developer/sylsir/issues)

---

## Türkçe

AES-256-GCM kimliği doğrulanmış şifreleme modülü. PBKDF2 anahtar türetme, benzersiz nonce, tahrif tespiti.

### Özellikler

- AES-256-GCM (NIST onaylı, askeri düzey)
- PBKDF2-SHA256 ile parola tabanlı anahtar türetme
- Her şifrelemede 12 byte benzersiz nonce
- 16 byte GCM authentication tag — tahrip tespiti
- 32 byte dışında anahtar → SylsirError
- Web Crypto API ile tarayıcıda da çalışır

### Kurulum / Kullanım

```bash
pip install cryptography
from syl.sylsir import SylsirMotoru
sir = SylsirMotoru(os.urandom(32))
```

---

## English

AES-256-GCM authenticated encryption module. PBKDF2 key derivation, unique nonce per encryption, tamper detection.

### Features

- AES-256-GCM (NIST-approved, military-grade)
- PBKDF2-SHA256 password-based key derivation
- Unique 12-byte nonce per encryption
- 16-byte GCM authentication tag — tamper detection
- Non-32-byte key → SylsirError
- Also works in browser via Web Crypto API

### Quick Start

```bash
pip install cryptography
from syl.sylsir import SylsirMotoru
sir = SylsirMotoru(os.urandom(32))
```

---

## 📱 PWA — Cihazına Yükle / Install on Device

| Platform | Adımlar |
|----------|---------|
| 🤖 Android | Chrome → ⋮ → Ana ekrana ekle |
| 🍎 iPhone/iPad | Safari → Paylaş ↑ → Ana Ekrana Ekle |
| 💻 Windows/Mac | Chrome/Edge → ⊕ adres çubuğu → Yükle |

İnternetsiz çalışır · Reklam yok · Veri toplanmaz · MIT lisansı

---

## 🤝 Katkı / Contributing

Öneri, hata bildirimi veya katkı için:

- **[💡 Öneri Gönder / Suggest an improvement](https://github.com/mustafa-soylu-full-stack-developer/sylsir/issues/new?template=suggestion.md)**
- **[🐛 Hata Bildir / Report a bug](https://github.com/mustafa-soylu-full-stack-developer/sylsir/issues/new?template=bug_report.md)**
- Pull Request: `main` branch'ine gönderin, CI geçmeli

---

## 📬 İletişim / Contact

[![GitHub](https://img.shields.io/badge/GitHub-mustafa--soylu--full--stack--developer-black?logo=github)](https://github.com/mustafa-soylu-full-stack-developer)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Mustafa%20SOYLU-0077B5?logo=linkedin)](https://www.linkedin.com/in/mustafa-soylu-full-stack-developer/)
[![X](https://img.shields.io/badge/X-mustafasoylu-black?logo=x)](https://x.com/mustafasoylu)

---

<sub>Mustafa SOYLU tarafından insanlık adına ücretsiz geliştirilmiştir. / Developed free of charge by Mustafa SOYLU for the benefit of everyone.</sub>
