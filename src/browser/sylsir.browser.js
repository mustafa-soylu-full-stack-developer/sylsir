/**
 * SylSir Browser v2.65 — Web Crypto API
 * RSA-4096 + AES-256-GCM Hibrit Sifreleme
 * Gelistirici: Mustafa SOYLU
 *
 * GELISTIRME NOTU / DEVELOPMENT NOTE:
 * Bu modul suan aktif gelistirme asamasindadir.
 * Chrome, Firefox, Safari gibi tarayicilarin yerlesik
 * kripto kutuphanelerine henuz entegre edilmemistir.
 * Web Crypto API (SubtleCrypto) uzerinden calisir.
 * Resmi tarayici ve platform entegrasyonu icin basvurular
 * program tamamlandiktan sonra yapilacaktir.
 *
 * This module is currently in active development.
 * Not yet integrated into Chrome/Firefox/Safari built-in
 * crypto libraries. Runs via Web Crypto API (SubtleCrypto).
 * Official browser/platform integration submissions will
 * be made after the program is complete.
 *
 * https://github.com/mustafa-soylu-full-stack-developer/sylsir
 */

const SylSirBrowser = (() => {
  'use strict';

  const subtle = crypto.subtle;

  // ── Yardimci: ArrayBuffer <-> Hex / Base64 ──────────────────
  function bufToHex(buf) {
    return Array.from(new Uint8Array(buf))
      .map(b => b.toString(16).padStart(2, '0')).join('');
  }
  function hexToBuf(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2)
      bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
    return bytes.buffer;
  }
  function bufToB64(buf) {
    return btoa(String.fromCharCode(...new Uint8Array(buf)));
  }
  function b64ToBuf(b64) {
    const bin = atob(b64);
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    return buf.buffer;
  }
  function strToBuf(str) {
    return new TextEncoder().encode(str).buffer;
  }
  function bufToStr(buf) {
    return new TextDecoder().decode(buf);
  }

  // ── SHA-256 / SHA-512 Hash ───────────────────────────────────
  async function hash(veri, algoritma = 'SHA-256') {
    const buf = typeof veri === 'string' ? strToBuf(veri) : veri;
    const digest = await subtle.digest(algoritma, buf);
    return bufToHex(digest);
  }

  // ── PBKDF2 Anahtar Turetme ───────────────────────────────────
  async function pbkdf2(sifre, salt, iterasyon = 310000) {
    const keyMat = await subtle.importKey(
      'raw', strToBuf(sifre), 'PBKDF2', false, ['deriveKey']
    );
    return subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: typeof salt === 'string' ? strToBuf(salt) : salt,
        iterations: iterasyon,
        hash: 'SHA-256'
      },
      keyMat,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  // ── AES-256-GCM Sifrele / Coz ───────────────────────────────
  async function aesGcmSifrele(veri, anahtar) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const buf   = typeof veri === 'string' ? strToBuf(veri) : veri;
    const cipher = await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce },
      anahtar, buf
    );
    // Paket: [12B nonce][cipher+16B auth_tag]
    const paket = new Uint8Array(12 + cipher.byteLength);
    paket.set(nonce, 0);
    paket.set(new Uint8Array(cipher), 12);
    return paket.buffer;
  }

  async function aesGcmCoz(paket, anahtar) {
    const bytes = new Uint8Array(paket);
    const nonce  = bytes.slice(0, 12);
    const cipher = bytes.slice(12);
    return subtle.decrypt(
      { name: 'AES-GCM', iv: nonce },
      anahtar, cipher
    );
  }

  // ── RSA-4096 Anahtar Cifti Uret ─────────────────────────────
  async function anahtarUret() {
    return subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 4096,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256'
      },
      true,
      ['encrypt', 'decrypt']
    );
  }

  // ── RSA Public Key Export (PEM) ──────────────────────────────
  async function pubKeyExport(key) {
    const spki = await subtle.exportKey('spki', key);
    return '-----BEGIN PUBLIC KEY-----
' +
      bufToB64(spki).match(/.{1,64}/g).join('
') +
      '
-----END PUBLIC KEY-----';
  }

  // ── RSA Private Key Export (PEM) ────────────────────────────
  async function privKeyExport(key) {
    const pkcs8 = await subtle.exportKey('pkcs8', key);
    return '-----BEGIN PRIVATE KEY-----
' +
      bufToB64(pkcs8).match(/.{1,64}/g).join('
') +
      '
-----END PRIVATE KEY-----';
  }

  // ── PEM -> CryptoKey Import ──────────────────────────────────
  async function pubKeyImport(pem) {
    const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
    return subtle.importKey(
      'spki', b64ToBuf(b64),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true, ['encrypt']
    );
  }

  async function privKeyImport(pem) {
    const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
    return subtle.importKey(
      'pkcs8', b64ToBuf(b64),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true, ['decrypt']
    );
  }

  // ── Hibrit Sifrele: RSA-OAEP(AES key) + AES-256-GCM(veri) ──
  async function sifrele(veri, pubKey) {
    // 1. Rastgele AES-256 anahtari uret
    const aesKey = await subtle.generateKey(
      { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
    );
    // 2. Veriyi AES-GCM ile sifrele
    const nonce  = crypto.getRandomValues(new Uint8Array(12));
    const buf    = typeof veri === 'string' ? strToBuf(veri) : veri;
    const cipher = await subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aesKey, buf);
    // 3. AES anahtarini RSA-OAEP ile sifrele
    const rawAes  = await subtle.exportKey('raw', aesKey);
    const encKey  = await subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, rawAes);
    // 4. Paket: [2B encKey_len][encKey][12B nonce][cipher]
    const encKeyArr = new Uint8Array(encKey);
    const paket = new Uint8Array(2 + encKeyArr.length + 12 + cipher.byteLength);
    const dv = new DataView(paket.buffer);
    dv.setUint16(0, encKeyArr.length, false);
    paket.set(encKeyArr, 2);
    paket.set(nonce, 2 + encKeyArr.length);
    paket.set(new Uint8Array(cipher), 2 + encKeyArr.length + 12);
    return bufToB64(paket.buffer);
  }

  // ── Hibrit Coz ───────────────────────────────────────────────
  async function coz(paketB64, privKey) {
    const bytes  = new Uint8Array(b64ToBuf(paketB64));
    const dv     = new DataView(bytes.buffer);
    const keyLen = dv.getUint16(0, false);
    const encKey = bytes.slice(2, 2 + keyLen);
    const nonce  = bytes.slice(2 + keyLen, 2 + keyLen + 12);
    const cipher = bytes.slice(2 + keyLen + 12);
    // RSA ile AES anahtarini coz
    const rawAes = await subtle.decrypt({ name: 'RSA-OAEP' }, privKey, encKey);
    // AES anahtarini import et
    const aesKey = await subtle.importKey('raw', rawAes, { name: 'AES-GCM' }, false, ['decrypt']);
    // Veriyi coz
    const plain  = await subtle.decrypt({ name: 'AES-GCM', iv: nonce }, aesKey, cipher);
    return bufToStr(plain);
  }

  // ── RSA-PSS Dijital Imza ─────────────────────────────────────
  async function imzaAnahtarUret() {
    return subtle.generateKey(
      {
        name: 'RSA-PSS',
        modulusLength: 4096,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-512'
      },
      true,
      ['sign', 'verify']
    );
  }

  async function imzala(mesaj, privKey) {
    const buf = typeof mesaj === 'string' ? strToBuf(mesaj) : mesaj;
    const sig = await subtle.sign(
      { name: 'RSA-PSS', saltLength: 64 }, privKey, buf
    );
    return bufToB64(sig);
  }

  async function dogrula(mesaj, imzaB64, pubKey) {
    const buf = typeof mesaj === 'string' ? strToBuf(mesaj) : mesaj;
    return subtle.verify(
      { name: 'RSA-PSS', saltLength: 64 },
      pubKey, b64ToBuf(imzaB64), buf
    );
  }

  // ── Sifre Tabanli Sifrele (PBKDF2 + AES-GCM) ────────────────
  async function sifreSifrele(veri, sifre) {
    const salt  = crypto.getRandomValues(new Uint8Array(16));
    const key   = await pbkdf2(sifre, salt);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const buf   = typeof veri === 'string' ? strToBuf(veri) : veri;
    const cipher = await subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, buf);
    // Paket: [16B salt][12B nonce][cipher]
    const paket = new Uint8Array(16 + 12 + cipher.byteLength);
    paket.set(salt, 0);
    paket.set(nonce, 16);
    paket.set(new Uint8Array(cipher), 28);
    return bufToB64(paket.buffer);
  }

  async function sifreCoz(paketB64, sifre) {
    const bytes  = new Uint8Array(b64ToBuf(paketB64));
    const salt   = bytes.slice(0, 16);
    const nonce  = bytes.slice(16, 28);
    const cipher = bytes.slice(28);
    const key    = await pbkdf2(sifre, salt);
    const plain  = await subtle.decrypt({ name: 'AES-GCM', iv: nonce }, key, cipher);
    return bufToStr(plain);
  }

  // ── Public API ───────────────────────────────────────────────
  return {
    // Temel hash
    hash,
    sha256: (v) => hash(v, 'SHA-256'),
    sha512: (v) => hash(v, 'SHA-512'),

    // RSA-4096 + AES-256-GCM hibrit
    anahtarUret,
    sifrele,
    coz,
    pubKeyExport,
    privKeyExport,
    pubKeyImport,
    privKeyImport,

    // Dijital imza (RSA-PSS-SHA512)
    imzaAnahtarUret,
    imzala,
    dogrula,

    // Sifre tabanli sifreleme
    sifreSifrele,
    sifreCoz,

    // PBKDF2
    pbkdf2,

    // Yardimcilar
    bufToHex, hexToBuf, bufToB64, b64ToBuf, strToBuf, bufToStr
  };
})();

// CommonJS / ES module uyumlulugu
if (typeof module !== 'undefined') module.exports = SylSirBrowser;
if (typeof window !== 'undefined') window.SylSirBrowser = SylSirBrowser;
