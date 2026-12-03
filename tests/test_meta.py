"""Metadados: leitura e limpeza (offline, arquivos sintéticos)."""
import io
import os
import struct
import unittest
import zipfile

from helpers import exif_tiff, jpeg_with_exif, png_with_text, write  # noqa: F401  (ajusta sys.path)

from osintkit import meta
from osintkit.meta import detect, docs, exif, images


class TestExif(unittest.TestCase):
    def test_gps_e_aparelho(self):
        e = exif.parse(exif_tiff())
        k = e["chave"]
        self.assertEqual(k["fabricante"], "samsung")
        self.assertEqual(k["modelo"], "SM-S918B")
        self.assertEqual(k["serie_camera"], "R5CW12345XY")
        self.assertEqual(k["data_original"], "2024:07:14 18:22:05")
        self.assertAlmostEqual(k["gps"]["lat"], -(23 + 33 / 60 + 1.5 / 3600), places=5)
        self.assertAlmostEqual(k["gps"]["lon"], -(46 + 37 / 60 + 30 / 3600), places=5)

    def test_gps_decimal(self):
        self.assertAlmostEqual(exif.gps_decimal(((10, 1), (30, 1), (0, 1)), "N"), 10.5)
        self.assertAlmostEqual(exif.gps_decimal(((10, 1), (30, 1), (0, 1)), "S"), -10.5)


class TestJpeg(unittest.TestCase):
    def test_analisa_e_limpa(self):
        p = write("foto.jpg", jpeg_with_exif())
        r = meta.analyze(p)
        self.assertEqual(r["arquivo"]["tipo"], "jpeg")
        self.assertIsNotNone(r["resumo"]["gps"])
        self.assertEqual(r["resumo"]["privacidade"]["nivel"], "alto")
        out = p.replace(".jpg", "_limpo.jpg")
        removed = meta.strip(p, out)
        self.assertTrue(removed)
        r2 = meta.analyze(out)
        self.assertIsNone(r2["resumo"]["gps"])
        self.assertEqual(r2["resumo"]["aparelho"], [])
        # orientação preservada (foto não pode ficar de lado)
        self.assertEqual(r2["chave"].get("orientacao"), 6)
        with open(out, "rb") as f:
            data = f.read()
        self.assertTrue(data.startswith(b"\xff\xd8") and data.rstrip(b"\x00").endswith(b"\xff\xd9"))
        self.assertNotIn(b"samsung", data)

    def test_dados_depois_do_fim(self):
        p = write("motion.jpg", jpeg_with_exif() + b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 16)
        r = meta.analyze(p)
        self.assertTrue(r["oculto"])
        self.assertIsNotNone(r["oculto"][0]["video_offset"])
        vid = meta.motion_video(p, r)
        self.assertTrue(vid and vid[4:8] == b"ftyp")


class TestPng(unittest.TestCase):
    def test_stable_diffusion(self):
        p = write("ia.png", png_with_text({"parameters": "um gato astronauta\nSteps: 20, Sampler: Euler a, Seed: 42"}))
        r = meta.analyze(p)
        self.assertTrue(r["ia"])
        self.assertEqual(r["geracao_ia"]["seed"], "42")
        out = p.replace(".png", "_limpo.png")
        meta.strip(p, out)
        self.assertFalse(meta.analyze(out)["ia"])



def _box(typ: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + typ + body


def _m4a() -> bytes:
    def item(typ, text):
        return _box(typ, _box(b"data", struct.pack(">II", 1, 0) + text.encode()))
    ilst = _box(b"ilst", item(b"\xa9ART", "Fulano da Silva") + item(b"\xa9nam", "Gravacao secreta")
                + item(b"\xa9cmt", "gravado na casa do Joao") + item(b"\xa9too", "Lavf60.16.100"))
    meta_box = _box(b"meta", b"\x00" * 4 + _box(b"hdlr", b"\x00" * 8 + b"mdir" + b"\x00" * 13) + ilst)
    mvhd = _box(b"mvhd", b"\x00" * 4 + struct.pack(">IIII", 3800000000, 3800000000, 1000, 2000) + b"\x00" * 80)
    return (_box(b"ftyp", b"M4A \x00\x00\x02\x00M4A isom") + _box(b"moov", mvhd + _box(b"udta", meta_box))
            + _box(b"mdat", b"\x00" * 64))


class TestMp4(unittest.TestCase):
    def test_etiquetas_e_limpeza(self):
        data = _m4a()
        p = write("gravacao.m4a", data)
        r = meta.analyze(p)
        self.assertIn(["Artista", "Fulano da Silva"], r["resumo"]["quem"])
        self.assertIn(["Comentário", "gravado na casa do Joao"], r["resumo"]["textos"])
        self.assertTrue(r["resumo"]["quando"])  # mvhd: data de criação
        out = p.replace(".m4a", "_limpo.m4a")
        meta.strip(p, out, r)
        with open(out, "rb") as f:
            clean = f.read()
        self.assertEqual(len(clean), len(data))  # limpeza no lugar: nenhum deslocamento muda
        for txt in (b"Fulano", b"Gravacao", b"Joao", b"Lavf"):
            self.assertNotIn(txt, clean)
        r2 = meta.analyze(out)
        self.assertEqual((r2["resumo"]["quem"], r2["resumo"]["textos"]), ([], []))
        self.assertEqual(r2["resumo"]["quando"], [])  # datas do mvhd zeradas


class TestDetect(unittest.TestCase):
    def test_exe_disfarcado(self):
        pe = bytearray(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40)) + b"PE\x00\x00" + b"\x00" * 200
        p = write("foto_ferias.jpg", bytes(pe))
        s = detect.sniff(p)
        self.assertEqual(s["tipo"], "exe")
        self.assertFalse(s["extensao_confere"])
        self.assertIn("PERIGO", s["aviso"])

    def test_dupla_extensao(self):
        p = write("boleto.pdf.exe", b"MZ" + b"\x00" * 100)
        self.assertIn("extensão dupla", detect.sniff(p)["aviso"])

    def test_nome_whatsapp(self):
        c = detect.filename_clues("/x/IMG-20240501-WA0012.jpg")
        self.assertEqual(c["data"], "2024-05-01T00:00:00")
        self.assertIn("WhatsApp", c["origem"])


class TestDocs(unittest.TestCase):
    def _docx(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            z.writestr("docProps/core.xml", "<cp:coreProperties><dc:creator>Maria Souza</dc:creator>"
                                            "<cp:lastModifiedBy>joao</cp:lastModifiedBy></cp:coreProperties>")
            z.writestr("docProps/app.xml", "<Properties><Company>ACME</Company><Template>"
                                           "C:\\Users\\maria\\Normal.dotm</Template></Properties>")
            z.writestr("word/document.xml", '<w:document><w:ins w:author="Pedro"/></w:document>')
        return b.getvalue()

    def test_docx(self):
        p = write("contrato.docx", self._docx())
        r = meta.analyze(p)
        self.assertEqual(r["chave"]["autor"], "Maria Souza")
        self.assertEqual(r["chave"]["empresa"], "ACME")
        self.assertIn("maria", r["usuarios_windows"])
        self.assertIn("Pedro", r["autores_internos"])
        out = p.replace(".docx", "_limpo.docx")
        meta.strip(p, out)
        r2 = meta.analyze(out)
        self.assertNotIn("autor", r2["chave"])
        self.assertNotIn("empresa", r2["chave"])
        self.assertNotIn("Pedro", r2.get("autores_internos", {}))

    def test_pdf(self):
        from pypdf import PdfWriter
        w = PdfWriter()
        w.add_blank_page(width=595, height=842)
        w.add_metadata({"/Author": "Fulano", "/Producer": "LibreOffice 7.5"})
        w.add_js("app.alert(1);")
        b = io.BytesIO()
        w.write(b)
        p = write("doc.pdf", b.getvalue())
        r = meta.analyze(p)
        self.assertEqual(r["chave"]["autor"], "Fulano")
        self.assertTrue(any("JavaScript" in a for a in r["avisos"]))
        out = p.replace(".pdf", "_limpo.pdf")
        meta.strip(p, out)
        self.assertNotIn("autor", meta.analyze(out)["chave"])

    def test_eml(self):
        eml = (b"Received: from x (y [185.220.101.5]) by mx.google.com; Tue, 1 Oct 2024 10:00:00 -0700\r\n"
               b"From: Banco <suporte@banco-falso.xyz>\r\nReply-To: golpe@gmail.com\r\nSubject: oi\r\n"
               b"Authentication-Results: mx; spf=fail; dkim=none; dmarc=fail\r\n\r\ncorpo https://banco-falso.xyz/x\r\n")
        p = write("golpe.eml", eml)
        r = meta.analyze(p)
        self.assertEqual(r["email"]["ip_origem_provavel"], "185.220.101.5")
        self.assertTrue(any("Responder para" in a for a in r["avisos"]))
        self.assertIn("https://banco-falso.xyz/x", r["links"])

    def test_pdf_date(self):
        self.assertEqual(docs.pdf_date("D:20240115103000-03'00'"), "2024-01-15T10:30:00-03:00")
        self.assertEqual(docs.pdf_date("D:20240115"), "2024-01-15T00:00:00")


class TestIocs(unittest.TestCase):
    def test_texto(self):
        from osintkit.meta.other import iocs
        t = ("fulano@gmail.com 8.8.8.8 192.168.0.1 CPF 529.982.247-25 111.111.111-11 "
             "BTC 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3")
        r = iocs(t)
        self.assertEqual(r["emails"], ["fulano@gmail.com"])
        self.assertEqual(r["ipv4"], ["8.8.8.8"])
        self.assertEqual(r["cpf"], ["529.982.247-25"])
        self.assertEqual(r["bitcoin"], ["1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"])


if __name__ == "__main__":
    unittest.main()
