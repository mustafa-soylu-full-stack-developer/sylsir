# -*- coding: utf-8 -*-
"""SylSir v2 hibrit testleri."""
import os, unittest
try:
    from syl.sylsir_v2 import SylsirV2, SylsirV2Error
    AVAILABLE = True
except ImportError:
    AVAILABLE = False


@unittest.skipUnless(AVAILABLE, "cryptography not installed")
class TestAnahtar(unittest.TestCase):
    def test_4096(self):
        p, u = SylsirV2.anahtar_uret(4096)
        self.assertIsNotNone(p); self.assertIsNotNone(u)
    def test_2048(self):
        p, u = SylsirV2.anahtar_uret(2048)
        self.assertIsNotNone(p)
    def test_gecersiz(self):
        with self.assertRaises(SylsirV2Error):
            SylsirV2.anahtar_uret(1024)
    def test_pem_roundtrip(self):
        p, u = SylsirV2.anahtar_uret(2048)
        s = SylsirV2(private_key=p, public_key=u)
        pem_p, pem_u = s.pem_al()
        self.assertIn(b"BEGIN PRIVATE KEY", pem_p)
        self.assertIn(b"BEGIN PUBLIC KEY", pem_u)


@unittest.skipUnless(AVAILABLE, "cryptography not installed")
class TestSifrele(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, cls.pub = SylsirV2.anahtar_uret(2048)

    def test_roundtrip(self):
        enc = SylsirV2(public_key=self.pub)
        dec = SylsirV2(private_key=self.priv)
        for m in [b"", b"a", b"Merhaba SylSir v2!", b"\x00\xff"*100]:
            self.assertEqual(dec.coz(enc.sifrele(m)), m)

    def test_yanlis_priv(self):
        p2, _ = SylsirV2.anahtar_uret(2048)
        enc = SylsirV2(public_key=self.pub)
        dec = SylsirV2(private_key=p2)
        with self.assertRaises(SylsirV2Error):
            dec.coz(enc.sifrele(b"veri"))

    def test_tahrip(self):
        enc = SylsirV2(public_key=self.pub)
        dec = SylsirV2(private_key=self.priv)
        pkt = bytearray(enc.sifrele(b"veri"))
        pkt[-1] ^= 0xFF
        with self.assertRaises(SylsirV2Error):
            dec.coz(bytes(pkt))

    def test_buyuk_veri(self):
        enc = SylsirV2(public_key=self.pub)
        dec = SylsirV2(private_key=self.priv)
        big = os.urandom(1024 * 512)
        self.assertEqual(dec.coz(enc.sifrele(big)), big)


@unittest.skipUnless(AVAILABLE, "cryptography not installed")
class TestImza(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, cls.pub = SylsirV2.anahtar_uret(2048)
        cls.s = SylsirV2(private_key=cls.priv, public_key=cls.pub)

    def test_roundtrip(self):
        m = b"Mustafa SOYLU tarafindan imzalanmistir"
        self.assertTrue(self.s.dogrula(m, self.s.imzala(m)))

    def test_yanlis_mesaj(self):
        imza = self.s.imzala(b"dogru")
        self.assertFalse(self.s.dogrula(b"yanlis", imza))

    def test_bos(self):
        imza = self.s.imzala(b"")
        self.assertTrue(self.s.dogrula(b"", imza))

    def test_yanlis_pub(self):
        p2, u2 = SylsirV2.anahtar_uret(2048)
        s2 = SylsirV2(private_key=p2, public_key=u2)
        imza = self.s.imzala(b"m")
        self.assertFalse(s2.dogrula(b"m", imza))


@unittest.skipUnless(AVAILABLE, "cryptography not installed")
class TestGenis(unittest.TestCase):
    def test_register_alg(self):
        SylsirV2.register_algorithm(
            "xor", lambda k, d: bytes(b^k[0] for b in d),
                   lambda k, d: bytes(b^k[0] for b in d))
        self.assertIn("xor", SylsirV2._ALGORITHMS)

    def test_register_sign(self):
        SylsirV2.register_signer(
            "dummy",
            lambda k, m: b"\x00"*64,
            lambda k, m, s: s == b"\x00"*64)
        self.assertIn("dummy", SylsirV2._SIGNERS)


if __name__ == "__main__":
    unittest.main()
