"""Utilidades dos testes: pasta de dados temporária (nunca toca no ~/.claude-osint real) e arquivos sintéticos."""
import base64
import os
import struct
import sys
import tempfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="osint-test-")
os.environ.setdefault("OSINT_HOME", os.path.join(TMP, "home"))
os.environ.setdefault("OSINT_RELATORIOS", os.path.join(TMP, "relatorios"))

TINY_JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQFxQYGBcUFhYaHSUfGhsjHBYWICwgIyYnKSopGR8tMC0o"
    "MCUoKSj/2wBDAQcHBwoIChMKChMoGhYaKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCj/wAARCAAGAAgD"
    "ASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKB"
    "kaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZ"
    "mqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQF"
    "BgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5"
    "OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX"
    "2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDy6iiivmj9tP/Z")


def _ifd(entries, base, extra_after):
    """entries: list of (tag, type, count, value_bytes). Retorna (bytes do IFD, bytes extras)."""
    out = struct.pack(">H", len(entries))
    data = b""
    data_off = base + 2 + 12 * len(entries) + 4
    for tag, typ, count, val in sorted(entries):
        if len(val) <= 4:
            out += struct.pack(">HHI", tag, typ, count) + val.ljust(4, b"\x00")
        else:
            out += struct.pack(">HHII", tag, typ, count, data_off + len(data))
            data += val + (b"\x00" if len(val) % 2 else b"")
    out += struct.pack(">I", 0)
    return out, data


def exif_tiff(make="samsung", model="SM-S918B", serial="R5CW12345XY", lat=(23, 33, 1.5), lon=(46, 37, 30),
              date="2024:07:14 18:22:05", orientation=6) -> bytes:
    """Bloco TIFF (big-endian) com IFD0 + EXIF + GPS, como as câmeras gravam."""
    def asc(s):
        b = s.encode() + b"\x00"
        return (2, len(b), b)

    def rat(*vals):
        b = b"".join(struct.pack(">II", int(v * 1000), 1000) for v in vals)
        return (5, len(vals), b)
    # layout: header(8) | IFD0 | dados IFD0 | EXIF IFD | dados | GPS IFD | dados
    ifd0_tags = [(0x010F, *asc(make)), (0x0110, *asc(model)), (0x0112, 3, 1, struct.pack(">H", orientation)),
                 (0x8769, 4, 1, b"\x00\x00\x00\x00"), (0x8825, 4, 1, b"\x00\x00\x00\x00")]
    exif_tags = [(0x9003, *asc(date)), (0xA431, *asc(serial))]
    gps_tags = [(0x0001, 2, 2, b"S\x00"), (0x0002, *rat(*lat)), (0x0003, 2, 2, b"W\x00"), (0x0004, *rat(*lon))]
    ifd0, d0 = _ifd(ifd0_tags, 8, 0)
    exif_off = 8 + len(ifd0) + len(d0)
    exif_ifd, d1 = _ifd(exif_tags, exif_off, 0)
    gps_off = exif_off + len(exif_ifd) + len(d1)
    ifd0_tags = [t if t[0] not in (0x8769, 0x8825) else (t[0], 4, 1, struct.pack(">I", exif_off if t[0] == 0x8769
                                                                                   else gps_off))
                 for t in ifd0_tags]
    ifd0, d0 = _ifd(ifd0_tags, 8, 0)
    gps_ifd, d2 = _ifd(gps_tags, gps_off, 0)
    return b"MM\x00\x2a\x00\x00\x00\x08" + ifd0 + d0 + exif_ifd + d1 + gps_ifd + d2


def jpeg_with_exif(**kw) -> bytes:
    tiff = exif_tiff(**kw)
    app1 = b"Exif\x00\x00" + tiff
    seg = b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1
    return TINY_JPEG[:2] + seg + TINY_JPEG[2:]


def png_with_text(texts: dict) -> bytes:
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    body = chunk(b"IHDR", ihdr)
    for k, v in texts.items():
        body += chunk(b"tEXt", k.encode("latin-1") + b"\x00" + v.encode("latin-1"))
    body += chunk(b"IDAT", idat) + chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + body


def write(name: str, data: bytes) -> str:
    p = os.path.join(TMP, name)
    with open(p, "wb") as f:
        f.write(data)
    return p
