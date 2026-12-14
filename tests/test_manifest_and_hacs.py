"""Static validation tests for HACS, Hassfest, translations, icons, and brand PNGs."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import struct
import unittest
import zlib

from tests.conftest_stubs import install_stubs_if_needed

install_stubs_if_needed()

REPO_ROOT = Path(__file__).resolve().parents[1]
COMP_DIR = REPO_ROOT / "custom_components" / "igloohome_app"


def _flatten_keys(data: object, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(data, dict):
        for k, v in data.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                keys |= _flatten_keys(v, full)
            else:
                keys.add(full)
    return keys


class TestManifestAndHacsValidation(unittest.TestCase):
    """Validate HACS and Home Assistant Hassfest repository requirements."""

    def test_hacs_json(self) -> None:
        hacs_path = REPO_ROOT / "hacs.json"
        self.assertTrue(hacs_path.is_file(), "hacs.json must exist at repo root")
        hacs = json.loads(hacs_path.read_text(encoding="utf-8"))
        self.assertIn("name", hacs)
        self.assertTrue(hacs["name"])

    def test_manifest_hassfest_key_order_and_fields(self) -> None:
        manifest_path = COMP_DIR / "manifest.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        keys = list(manifest.keys())
        self.assertEqual(keys[0], "domain")
        self.assertEqual(keys[1], "name")
        self.assertEqual(
            keys[2:],
            sorted(keys[2:]),
            "Hassfest requires manifest keys after domain & name to be sorted alphabetically",
        )

        self.assertEqual(manifest["domain"], COMP_DIR.name)
        self.assertTrue(manifest["config_flow"])
        self.assertEqual(manifest["iot_class"], "cloud_polling")
        self.assertEqual(manifest["integration_type"], "hub")
        self.assertIn("documentation", manifest)
        self.assertIn("issue_tracker", manifest)
        self.assertRegex(manifest["version"], r"^\d+\.\d+\.\d+$")

    def test_translations_and_icons_consistency(self) -> None:
        strings = json.loads((COMP_DIR / "strings.json").read_text(encoding="utf-8"))
        en = json.loads((COMP_DIR / "translations" / "en.json").read_text(encoding="utf-8"))
        de = json.loads((COMP_DIR / "translations" / "de.json").read_text(encoding="utf-8"))
        icons = json.loads((COMP_DIR / "icons.json").read_text(encoding="utf-8"))

        self.assertEqual(_flatten_keys(strings), _flatten_keys(en))
        self.assertEqual(_flatten_keys(strings), _flatten_keys(de))

        for platform, entries in icons["entity"].items():
            self.assertIn(platform, strings["entity"])
            for t_key, icon_cfg in entries.items():
                self.assertIn(t_key, strings["entity"][platform])
                self.assertRegex(icon_cfg["default"], r"^mdi:[a-z0-9-]+$")

    def test_brand_png_integrity_and_dimensions(self) -> None:
        expected = {
            "icon.png": (256, 256),
            "icon@2x.png": (512, 512),
            "logo.png": (512, 256),
            "logo@2x.png": (1024, 512),
        }
        brand_dir = COMP_DIR / "brand"
        for filename, (exp_w, exp_h) in expected.items():
            path = brand_dir / filename
            self.assertTrue(path.is_file(), f"Missing brand asset {filename}")
            raw = path.read_bytes()
            self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))

            # Verify IHDR dimensions and chunk CRCs
            offset = 8
            saw_ihdr = False
            saw_iend = False
            while offset < len(raw):
                length = struct.unpack("!I", raw[offset : offset + 4])[0]
                tag = raw[offset + 4 : offset + 8]
                chunk_data = raw[offset + 8 : offset + 8 + length]
                crc_expected = struct.unpack(
                    "!I", raw[offset + 8 + length : offset + 12 + length]
                )[0]
                crc_actual = zlib.crc32(tag + chunk_data) & 0xFFFFFFFF
                self.assertEqual(crc_actual, crc_expected, f"Corrupt PNG CRC in {filename}")

                if tag == b"IHDR":
                    saw_ihdr = True
                    w, h, bit_depth, color_type = struct.unpack("!IIBB", chunk_data[:10])
                    self.assertEqual((w, h), (exp_w, exp_h))
                    self.assertEqual(bit_depth, 8)
                    self.assertEqual(color_type, 6)  # RGBA
                elif tag == b"IEND":
                    saw_iend = True
                offset += 12 + length

            self.assertTrue(saw_ihdr and saw_iend)

    def test_python_sources_syntax_and_mdi_lowercase(self) -> None:
        mdi_re = re.compile(r"mdi:[A-Za-z0-9_-]+")
        for py_file in sorted(COMP_DIR.glob("*.py")):
            src = py_file.read_text(encoding="utf-8")
            ast.parse(src, filename=str(py_file))
            for m in mdi_re.findall(src):
                self.assertEqual(
                    m,
                    m.lower(),
                    f"Uppercase MDI icon '{m}' found in {py_file.name}",
                )
