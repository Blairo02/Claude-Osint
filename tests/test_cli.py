"""Comandos diretos e componentes sem rede."""
import io
import json
import unittest
from contextlib import redirect_stdout

import helpers  # noqa: F401

from osintkit import cli
from osintkit.core import util
from osintkit.modules import dorks


class TestCli(unittest.TestCase):
    def test_parser(self):
        p = cli.build_parser()
        a = p.parse_args(["user", "fulano", "--rapido"])
        self.assertEqual((a.cmd, a.alvo, a.rapido), ("user", "fulano", True))
        a = p.parse_args(["meta", "foto.jpg", "--limpar"])
        self.assertTrue(a.limpar)

    def test_cpf_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["cpf", "529.982.247-25", "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["valido"])

    def test_dorks(self):
        d = dorks.gerar("dominio", "exemplo.com.br")
        self.assertGreater(len(d["dorks"]), 5)
        self.assertTrue(all(x["links"] for x in d["dorks"]))

    def test_util(self):
        self.assertEqual(util.normalize_domain("https://WWW.Exemplo.com.br/x?y"), "exemplo.com.br")
        self.assertEqual(util.levenshtein("kitten", "sitting"), 3)
        self.assertIsNotNone(util.parse_date("2024-01-02T03:04:05Z"))


if __name__ == "__main__":
    unittest.main()
