"""Analisador de links: marcas imitadas e sinais no endereço (offline)."""
import unittest

import helpers  # noqa: F401

from osintkit.core import psl
from osintkit.modules import urlcheck


class TestLink(unittest.TestCase):
    def test_psl(self):
        self.assertEqual(psl.registered_domain("www.itau.com.br"), "itau.com.br")
        self.assertEqual(psl.registered_domain("a.b.exemplo.co.uk"), "exemplo.co.uk")

    def test_lookalike(self):
        self.assertIsNotNone(urlcheck.lookalike("itau-atualizacao.xyz"))
        self.assertIsNotNone(urlcheck.lookalike("nubank-seguro.top"))
        self.assertIsNotNone(urlcheck.lookalike("amaz0n-premio.top"))
        self.assertIsNone(urlcheck.lookalike("itau.com.br"))
        self.assertIsNone(urlcheck.lookalike("caixadagua.com.br"))
        self.assertIsNone(urlcheck.lookalike("storage.googleapis.com"))

    def test_oficial(self):
        self.assertTrue(urlcheck.official_owner("www.nubank.com.br"))
        self.assertIsNone(urlcheck.official_owner("nubank.com.br.golpe.xyz"))

    def test_sinais_no_endereco(self):
        ind = urlcheck.static_indicators("http://192.168.10.5/login/banco")
        self.assertTrue(ind)
        self.assertFalse([w for w, _ in urlcheck.static_indicators("https://www.google.com/") if w > 0])


if __name__ == "__main__":
    unittest.main()
