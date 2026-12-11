# -*- coding: utf-8 -*-
"""
sylsir_v2.py  —  RSA-4096 + AES-256-GCM Hibrit Sifreleme Motoru

Mimari:
  Sifrele : AES-256-GCM(rastgele_aes) → veriyi sifrele
            RSA-OAEP-SHA256(public_key) → AES anahtarini sifrele
  Paket   : [1B ver][16B salt][12B nonce][2B enc_len][enc_aes][cipher+tag]
  Coz     : RSA-OAEP-SHA256(private_key) → AES anahtarini coz
            AES-256-GCM → veriyi coz
  Imzala  : RSA-PSS-SHA512(private_key) → 512 byte imza
  Dogrula : RSA-PSS-SHA512(public_key)  → imzayi dogrula

Genisleme:
  SylsirV2.register_algorithm(name, enc_fn, dec_fn)
  SylsirV2.register_signer(name, sign_fn, verify_fn)

Versiyon   : 2.65
Gelistirici: Mustafa SOYLU
LinkedIn   : https://www.linkedin.com/in/mustafa-soylu-full-stack-developer/
X (Twitter): https://x.com/mustafasoylu
"""
from __future__ import annotations
import os, struct
from typing import Callable

try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidSignature
    _OK = True
except ImportError:
    _OK = False


class SylsirV2Error(Exception):
    """SylSir v2 hibrit sifreleme hatalari."""


class SylsirV2:
    """
    RSA-4096 + AES-256-GCM hibrit sifreleme motoru.

    Ornek:
        priv, pub = SylsirV2.anahtar_uret(4096)
        enc = SylsirV2(public_key=pub)
        dec = SylsirV2(private_key=priv)
        sifreli = enc.sifrele(b"veri")
        acik    = dec.coz(sifreli)      # == b"veri"

        s = SylsirV2(private_key=priv, public_key=pub)
        imza = s.imzala(b"mesaj")
        assert s.dogrula(b"mesaj", imza)
    """

    # Genisleme kayitcisi
    _ALGORITHMS: dict[str, tuple] = {}
    _SIGNERS:    dict[str, tuple] = {}

    # Paket sabitleri
    _VER   = b"\x02"
    _SALT  = 16
    _NONCE = 12

    def __init__(
        self,
        private_key=None,
        public_key=None,
        rsa_bits: int = 4096,
    ):
        if not _OK:
            raise SylsirV2Error(
                "Eksik paket: pip install cryptography"
            )
        self._priv = private_key
        self._pub  = public_key
        self._rsa_bits = rsa_bits

    # ----------------------------------------------------------------
    # Anahtar Yonetimi
    # ----------------------------------------------------------------
    @staticmethod
    def anahtar_uret(bits: int = 4096):
        """RSA anahtar cifti uretir. Desteklenen: 2048, 4096."""
        if not _OK:
            raise SylsirV2Error("pip install cryptography")
        if bits not in (2048, 4096):
            raise SylsirV2Error("bits 2048 veya 4096 olmali")
        priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        return priv, priv.public_key()

    def pem_al(self, sifre: bytes | None = None) -> tuple[bytes, bytes]:
        """(priv_pem, pub_pem) dondurur."""
        if not (self._priv and self._pub):
            raise SylsirV2Error("Hem priv hem pub key gerekli")
        enc = (serialization.BestAvailableEncryption(sifre)
               if sifre else serialization.NoEncryption())
        return (
            self._priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, enc),
            self._pub.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo),
        )

    @staticmethod
    def pem_yukle(priv_pem: bytes, pub_pem: bytes,
                  sifre: bytes | None = None):
        """PEM baytlardan SylsirV2 ornegi olusturur."""
        priv = serialization.load_pem_private_key(priv_pem, password=sifre)
        pub  = serialization.load_pem_public_key(pub_pem)
        return SylsirV2(private_key=priv, public_key=pub)

    # ----------------------------------------------------------------
    # Sifreleme
    # ----------------------------------------------------------------
    def sifrele(self, veri: bytes) -> bytes:
        """RSA-OAEP + AES-256-GCM hibrit sifrele."""
        if not self._pub:
            raise SylsirV2Error("Sifreleme icin public_key gerekli")
        if not isinstance(veri, (bytes, bytearray)):
            raise SylsirV2Error("veri bytes olmali")

        aes_key = os.urandom(32)
        nonce   = os.urandom(self._NONCE)
        salt    = os.urandom(self._SALT)

        cipher  = AESGCM(aes_key).encrypt(nonce, bytes(veri), None)

        enc_key = self._pub.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        enc_len = struct.pack(">H", len(enc_key))
        return self._VER + salt + nonce + enc_len + enc_key + cipher

    def coz(self, paket: bytes) -> bytes:
        """Hibrit paketi cozer."""
        if not self._priv:
            raise SylsirV2Error("Cozme icin private_key gerekli")
        try:
            p = 0
            if paket[p:p+1] != self._VER:
                raise SylsirV2Error("Desteklenmeyen paket versiyonu")
            p += 1
            p += self._SALT                      # salt (atliyoruz)
            nonce   = paket[p:p+self._NONCE]; p += self._NONCE
            enc_len = struct.unpack(">H", paket[p:p+2])[0]; p += 2
            enc_key = paket[p:p+enc_len];          p += enc_len
            cipher  = paket[p:]

            aes_key = self._priv.decrypt(
                enc_key,
                padding.OAEP(
                    mgf=padding.MGF1(hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            return AESGCM(aes_key).decrypt(nonce, cipher, None)
        except SylsirV2Error:
            raise
        except Exception as e:
            raise SylsirV2Error(f"Cozme basarisiz: {e}") from e

    # ----------------------------------------------------------------
    # Imzalama
    # ----------------------------------------------------------------
    def imzala(self, mesaj: bytes) -> bytes:
        """RSA-PSS-SHA512 ile imzalar. 512 byte imza."""
        if not self._priv:
            raise SylsirV2Error("Imzalamak icin private_key gerekli")
        return self._priv.sign(
            mesaj,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA512()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA512(),
        )

    def dogrula(self, mesaj: bytes, imza: bytes) -> bool:
        """RSA-PSS imzasini dogrular. Zamanlama-guvenli."""
        if not self._pub:
            raise SylsirV2Error("Dogrulama icin public_key gerekli")
        try:
            self._pub.verify(
                imza, mesaj,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA512()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA512(),
            )
            return True
        except InvalidSignature:
            return False

    # ----------------------------------------------------------------
    # Genisleme API
    # ----------------------------------------------------------------
    @classmethod
    def register_algorithm(
        cls, name: str,
        enc_fn: Callable[[bytes, bytes], bytes],
        dec_fn: Callable[[bytes, bytes], bytes],
    ) -> None:
        """Ozel sifreleme algoritmasi kaydeder."""
        cls._ALGORITHMS[name] = (enc_fn, dec_fn)

    @classmethod
    def register_signer(
        cls, name: str,
        sign_fn: Callable[[bytes, bytes], bytes],
        verify_fn: Callable[[bytes, bytes, bytes], bool],
    ) -> None:
        """Ozel imza algoritmasi kaydeder."""
        cls._SIGNERS[name] = (sign_fn, verify_fn)

    # ----------------------------------------------------------------
    # Yardimcilar
    # ----------------------------------------------------------------
    @staticmethod
    def rastgele_anahtar(uzunluk: int = 32) -> bytes:
        if uzunluk < 16:
            raise SylsirV2Error("En az 16 byte")
        return os.urandom(uzunluk)

    def __repr__(self) -> str:
        mod = "priv+pub" if (self._priv and self._pub) else \
              "pub" if self._pub else "priv"
        return f"SylsirV2({mod}, {self._rsa_bits}-bit)"
