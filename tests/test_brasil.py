"""Validações brasileiras (offline)."""
import unittest

import helpers  # noqa: F401

from osintkit.modules import brasil


class TestBrasil(unittest.TestCase):
    def test_cnpj(self):
        self.assertTrue(brasil.cnpj_valido("11.222.333/0001-81"))
        self.assertTrue(brasil.cnpj_valido("00.000.000/0001-91"))
        self.assertTrue(brasil.cnpj_valido("12.ABC.345/01DE-35"))  # CNPJ alfanumérico (2026)
        self.assertFalse(brasil.cnpj_valido("11.222.333/0001-82"))
        self.assertFalse(brasil.cnpj_valido("11111111111111"))

    def test_cpf(self):
        self.assertTrue(brasil.cpf_valido("529.982.247-25"))
        self.assertFalse(brasil.cpf_valido("529.982.247-26"))
        self.assertFalse(brasil.cpf_valido("111.111.111-11"))
        self.assertEqual(brasil.cpf_info("52998224725")["regiao_fiscal"], "ES e RJ")

    def test_pix(self):
        code = ("00020126580014br.gov.bcb.pix0136123e4567-e12b-12d1-a456-4266554400005204000053039865802BR"
                "5913Fulano de Tal6008BRASILIA62070503***63041D3D")
        d = brasil.pix(code, consultar_dinamico=False)
        self.assertTrue(d["crc_ok"])
        self.assertEqual(d["recebedor"], "Fulano de Tal")
        bad = brasil.pix(code.replace("Fulano", "Fulana"), consultar_dinamico=False)
        self.assertFalse(bad["crc_ok"])

    def test_vencimento_boleto(self):
        self.assertEqual(brasil._vencimento(1000), "2025-02-22")
        self.assertEqual(brasil._vencimento(9999), "2025-02-21")

    def test_crc16(self):
        self.assertEqual(brasil.crc16_ccitt("123456789"), "29B1")


if __name__ == "__main__":
    unittest.main()
