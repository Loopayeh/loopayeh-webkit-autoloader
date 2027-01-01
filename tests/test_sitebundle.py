#!/usr/bin/env python3
"""Tests for the encrypted site bundle (sitebundle.py) and its build wiring."""

import http.client
import os
import re
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import sitebundle  # noqa: E402
import loopayeh_webkit_autoloader as autoloader  # noqa: E402


def sample_files():
    return {
        "index.html": b"<!doctype html><html><body>INDEX_MARKER_9f3a</body></html>",
        "styles.css": b"body { color: #fff; } /* CSS_MARKER_7c1d */",
        "src/main.js": b"const GH = 'https://example.invalid/payload.elf'; // JS_MARKER_4b2e",
        "src/firmware/offsets/14.40.js": b"const OFFSETS = {}; // DEEP_MARKER_1a2b",
        "certs/localhost.pem": b"-----BEGIN CERTIFICATE-----\nCERT_MARKER_5e6f\n-----END CERTIFICATE-----\n",
        "loopayeh/payloads/loopayeh-installer.elf": b"\x7fELF" + bytes(range(256)) * 4,
    }


class BundleCryptoTest(unittest.TestCase):
    def test_roundtrip(self):
        files = sample_files()
        blob = sitebundle.encrypt_files(files, nonce=b"\x01" * 16)
        self.assertEqual(sitebundle.decrypt_bundle(blob), files)

    def test_roundtrip_empty(self):
        blob = sitebundle.encrypt_files({}, nonce=b"\x02" * 16)
        self.assertEqual(sitebundle.decrypt_bundle(blob), {})

    def test_header_layout(self):
        files = sample_files()
        nonce = bytes(range(16))
        blob = sitebundle.encrypt_files(files, nonce=nonce)
        self.assertEqual(blob[:8], b"LHSB1\x00\x00\x00")
        self.assertEqual(blob[8:24], nonce)
        self.assertEqual(len(blob), 8 + 16 + 8 + len(blob[32:]))

    def test_random_nonce_changes_ciphertext(self):
        files = sample_files()
        a = sitebundle.encrypt_files(files)
        b = sitebundle.encrypt_files(files)
        self.assertNotEqual(a, b)
        self.assertEqual(sitebundle.decrypt_bundle(a), files)
        self.assertEqual(sitebundle.decrypt_bundle(b), files)

    def test_bad_nonce_length(self):
        with self.assertRaises(ValueError):
            sitebundle.encrypt_files({"index.html": b"x"}, nonce=b"short")

    def test_plaintext_absent_and_compressed(self):
        marker = b"LOOPAYEH_VERY_SECRET_PLAINTEXT_MARKER_0123456789"
        files = {
            "index.html": b"<html><body>" + marker * 200 + b"</body></html>",
            "src/main.js": b"// " + marker * 50,
            "secret.txt": b"SECRET_NAME_AND_BODY_" + b"A" * 5000,
        }
        blob = sitebundle.encrypt_files(files, nonce=b"\x03" * 16)
        self.assertNotIn(marker, blob)
        self.assertNotIn(b"<html", blob)
        self.assertNotIn(b"index.html", blob)
        self.assertNotIn(b"src/main.js", blob)
        self.assertNotIn(b"secret.txt", blob)
        raw_size = sum(len(v) for v in files.values())
        self.assertLess(len(blob), raw_size // 10)

    def test_tampered_ciphertext_rejected(self):
        blob = bytearray(sitebundle.encrypt_files(sample_files(), nonce=b"\x04" * 16))
        blob[-1] ^= 0x01
        with self.assertRaises(sitebundle.BundleError):
            sitebundle.decrypt_bundle(bytes(blob))

    def test_tampered_header_tag_rejected(self):
        blob = bytearray(sitebundle.encrypt_files(sample_files(), nonce=b"\x05" * 16))
        blob[24] ^= 0xFF  # first byte of the integrity tag
        with self.assertRaises(sitebundle.BundleError):
            sitebundle.decrypt_bundle(bytes(blob))

    def test_tampered_nonce_rejected(self):
        blob = bytearray(sitebundle.encrypt_files(sample_files(), nonce=b"\x06" * 16))
        blob[8] ^= 0x01
        with self.assertRaises(sitebundle.BundleError):
            sitebundle.decrypt_bundle(bytes(blob))

    def test_wrong_magic_and_truncation_rejected(self):
        blob = sitebundle.encrypt_files(sample_files(), nonce=b"\x07" * 16)
        with self.assertRaises(sitebundle.BundleError):
            sitebundle.decrypt_bundle(b"NOTABUNDLE" + blob[10:])
        with self.assertRaises(sitebundle.BundleError):
            sitebundle.decrypt_bundle(blob[:20])
        with self.assertRaises(sitebundle.BundleError):
            sitebundle.decrypt_bundle(blob[:len(blob) // 2])
        with self.assertRaises(sitebundle.BundleError):
            sitebundle.decrypt_bundle("not bytes")

    def test_unsafe_names_rejected(self):
        for bad in ("../evil.txt", "/etc/passwd", "a/../../b", "C:/win.ini", ""):
            with self.assertRaises(sitebundle.BundleError):
                sitebundle.encrypt_files({bad: b"x"})

    def test_load_bundle_missing_or_corrupt_is_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.bin"
            self.assertIsNone(sitebundle.load_bundle(missing))
            corrupt = Path(tmp) / "sitebundle.bin"
            corrupt.write_bytes(b"garbage")
            self.assertIsNone(sitebundle.load_bundle(corrupt))


class BundleStorageTest(unittest.TestCase):
    def _make_site(self, root: Path, files=None):
        site = root / "site"
        for rel, data in (files or sample_files()).items():
            path = site / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return site

    def test_build_bundle_and_load_site(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            site = self._make_site(tmp)
            out = tmp / "sitebundle.bin"
            dest = sitebundle.build_bundle(site, out)
            self.assertEqual(dest, out)
            self.assertTrue(out.is_file())

            # Even with the loose site/ folder present, the bundle wins.
            store = sitebundle.load_site([tmp])
            self.assertIsNotNone(store)
            self.assertEqual(store.source, "bundle")
            self.assertIsNone(store.root)
            self.assertEqual(store.files, sample_files())

            # Without any site/ folder, the bundle alone is enough.
            site.rename(tmp / "site_moved")
            store2 = sitebundle.load_site([tmp])
            self.assertEqual(store2.source, "bundle")
            self.assertEqual(store2.files, sample_files())

    def test_missing_bundle_falls_back_to_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            site = self._make_site(tmp)
            store = sitebundle.load_site([tmp])
            self.assertIsNotNone(store)
            self.assertEqual(store.source, "dir")
            self.assertEqual(Path(store.root), site)
            self.assertEqual(store.files, sample_files())

    def test_corrupt_bundle_falls_back_to_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            self._make_site(tmp)
            (tmp / "sitebundle.bin").write_bytes(b"corrupted bundle")
            store = sitebundle.load_site([tmp])
            self.assertIsNotNone(store)
            self.assertEqual(store.source, "dir")

    def test_nothing_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(sitebundle.load_site([tmp]))

    def test_cli_builds_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            site = self._make_site(tmp)
            out = tmp / "out" / "sitebundle.bin"
            code = sitebundle.main(["--site", str(site), "--out", str(out)])
            self.assertEqual(code, 0)
            self.assertTrue(out.is_file())
            self.assertEqual(sitebundle.decrypt_bundle(out.read_bytes()), sample_files())

    def test_cli_missing_site_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope"
            code = sitebundle.main(["--site", str(missing), "--out", str(Path(tmp) / "x.bin")])
            self.assertEqual(code, 1)


class ResolveRelTest(unittest.TestCase):
    def setUp(self):
        self.files = {
            "index.html": b"<html>",
            "styles.css": b"css",
            "src/main.js": b"js",
            "src/core.js": b"core",
            "sub/index.html": b"sub",
        }

    def check(self, pathname, expected):
        self.assertEqual(sitebundle.resolve_rel(self.files, pathname), expected)

    def test_routes(self):
        self.check("/", "index.html")
        self.check("/document/en/ps5/", "index.html")
        self.check("/document/en/ps5", "index.html")
        self.check("/document/ja/ps5/src/core.js", "src/core.js")
        self.check("/document/en/ps5/styles.css", "styles.css")
        self.check("/src/main.js", "src/main.js")
        self.check("/sub", "sub/index.html")
        self.check("/sub/", "sub/index.html")
        self.check("/document/en/ps5/sub", "sub/index.html")

    def test_unknown_and_traversal(self):
        self.check("/nope.js", None)
        self.check("/../index.html", None)
        self.check("/..%2f", None)
        self.check("/document/en/ps5/../../index.html", None)
        # Absolute / drive-ish paths never resolve outside the file table.
        self.assertEqual(sitebundle.resolve_rel(self.files, "/C:/Windows/win.ini"), None)


class HandlerBundleTest(unittest.TestCase):
    def test_handler_serves_decrypted_files(self):
        files = sample_files()
        files["src/main.js"] = (
            b"const GH = '" + autoloader.GITHUB_PM_URL.encode() + b"';"
        )
        store = sitebundle.SiteStore(files, "bundle")
        ctx = autoloader.AutoloaderContext(store, "HTTPS", payload_url="http://127.0.0.1:1/p.elf")
        server = autoloader.AutoloaderHTTPServer(("127.0.0.1", 0), autoloader.AutoloaderHTTPHandler)
        server.ctx = ctx
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]

            def get(path, method="GET"):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request(method, path)
                    resp = conn.getresponse()
                    return resp.status, dict(resp.getheaders()), resp.read()
                finally:
                    conn.close()

            status, headers, body = get("/document/en/ps5/")
            self.assertEqual(status, 200)
            self.assertIn(b"INDEX_MARKER_9f3a", body)
            self.assertIn("text/html", headers.get("Content-Type", ""))

            status, headers, body = get("/document/ja/ps5/src/main.js")
            self.assertEqual(status, 200)
            self.assertIn(b"http://127.0.0.1:1/p.elf", body)
            self.assertNotIn(autoloader.GITHUB_PM_URL.encode(), body)
            self.assertIn("javascript", headers.get("Content-Type", ""))

            status, headers, body = get("/document/en/ps5/loopayeh/payloads/loopayeh-installer.elf")
            self.assertEqual(status, 200)
            self.assertEqual(body, files["loopayeh/payloads/loopayeh-installer.elf"])
            self.assertEqual(headers.get("Content-Type"), "application/octet-stream")

            status, headers, body = get("/nope.js")
            self.assertEqual(status, 404)

            status, headers, body = get("/document/en/ps5/")
            self.assertEqual(status, 200)
            self.assertEqual(body, files["index.html"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


class BuildScriptTest(unittest.TestCase):
    def test_build_ps1_uses_optimize_and_encrypted_bundle(self):
        script = (ROOT / "build.ps1").read_text(encoding="utf-8")
        self.assertRegex(script, r"--optimize\s+2\b")
        self.assertIn("sitebundle.py", script)
        self.assertIn("sitebundle.bin", script)
        self.assertRegex(script, r'\$bundle\s*=\s*Join-Path\s+\$root\s+"sitebundle\.bin"')
        # No --add-data line may reference the raw site/ folder; the only
        # data added is the generated encrypted bundle.
        add_data = [line for line in script.splitlines() if "--add-data" in line]
        self.assertEqual(len(add_data), 1, add_data)
        self.assertRegex(add_data[0], r'--add-data\s+"\$bundle;\.')
        for line in add_data:
            self.assertNotRegex(line, r"(?i)\\site\b|;site\b")

    def test_gitignore_excludes_generated_bundle(self):
        ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("sitebundle.bin", ignore.split())

    def test_no_raw_site_data_in_pyinstaller_invocation(self):
        # The autoloader must load its site through sitebundle (bundle or dev dir).
        src = (ROOT / "loopayeh_webkit_autoloader.py").read_text(encoding="utf-8")
        self.assertIn("import sitebundle", src)
        self.assertIn("sitebundle.load_site(", src)
        self.assertIn("sitebundle.resolve_rel(", src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
