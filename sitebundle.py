"""Encrypted, self-contained site bundle for Loopayeh WebKit Autoloader.

Shipped Windows builds do not carry a loose ``site/`` folder with readable
HTML / JS / ELF files.  At build time (``build.ps1`` or running this module
directly) every file under ``site/`` is packed into one container, compressed
with zlib and encrypted into ``sitebundle.bin``:

  * ``sitebundle.bin`` - all files under ``site/`` (page, chain scripts,
    installer ELF, elfldr, certificate) keyed by their relative path.

At runtime the autoloader decrypts the bundle into memory and serves the files
from a ``{relative_path: bytes}`` dictionary; nothing from the site is written
to disk (the TLS certificate is briefly staged in a private temp file because
Python's ``ssl`` module only accepts a file path for ``load_cert_chain``, and
it is removed again on exit).  In source / dev mode a missing or damaged
bundle falls back to the normal loose ``site/`` folder.

The cipher is a stdlib-only SHA-256 counter-mode XOR stream cipher plus a
truncated SHA-256 integrity tag.  This is practical obfuscation for a private
source app, not a substitute for real secrets: the key ships with the app, so
a determined reverse engineer can still recover the files from the process or
from the executable.

Usage (build time):
    python sitebundle.py [--site site] [--out sitebundle.bin]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import struct
import sys
import zlib
from pathlib import Path

SITE_BUNDLE = "sitebundle.bin"
DEFAULT_SITE_DIR = "site"
SITE_MARKER = "index.html"

_MAGIC = b"LHSB1\x00\x00\x00"
_NONCE_LEN = 16
_TAG_LEN = 8
_HEADER_LEN = len(_MAGIC) + _NONCE_LEN + _TAG_LEN

# Cipher key material split into three parts and mixed at runtime, so no
# single literal in the compiled bytecode is the key by itself.
_KEY_FRONT = bytes((
    205, 228, 206, 36, 39, 210, 151, 59,
    105, 104, 141, 205, 172, 232, 154, 173,
))
_KEY_MID = bytes((
    150, 66, 16, 202, 230, 160, 8, 197,
    192, 189, 113, 142, 167, 131, 247, 146,
))
_KEY_BACK = bytes((
    110, 1, 214, 154, 144, 6, 102, 38,
    105, 244, 177, 149, 222, 245, 72, 33,
))


class BundleError(ValueError):
    """Raised when a site bundle is missing, truncated, corrupt or tampered."""


def _bundle_key() -> bytes:
    material = (
        bytes(b ^ 0x5A for b in _KEY_FRONT)
        + _KEY_MID[::-1]
        + _KEY_BACK
        + b"|loopayeh-webkit-autoloader-site|"
    )
    return hashlib.sha256(material).digest()


def _xor_stream(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """SHA-256 counter-mode keystream XOR (32-byte blocks)."""
    out = bytearray(len(data))
    n = len(data)
    pos = 0
    counter = 0
    prefix = key + nonce
    while pos < n:
        block = hashlib.sha256(prefix + counter.to_bytes(4, "big")).digest()
        chunk = data[pos:pos + 32]
        ln = len(chunk)
        if ln == 32:
            out[pos:pos + 32] = (
                int.from_bytes(chunk, "big") ^ int.from_bytes(block, "big")
            ).to_bytes(32, "big")
        else:
            padded = chunk + b"\x00" * (32 - ln)
            mixed = (
                int.from_bytes(padded, "big") ^ int.from_bytes(block, "big")
            ).to_bytes(32, "big")
            out[pos:pos + ln] = mixed[:ln]
        pos += ln
        counter += 1
    return bytes(out)


# ---------------------------------------------------------------------------
# container packing (plain, before compression + encryption)
# ---------------------------------------------------------------------------

def _normal_rel(name: str) -> str | None:
    """Return a safe posix relative path, or None when unsafe."""
    if not isinstance(name, str) or not name or "\x00" in name:
        return None
    text = name.replace("\\", "/")
    if text.startswith("/"):
        return None
    parts = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == ".." or re.match(r"^[A-Za-z]:$", part):
            return None
        parts.append(part)
    if not parts:
        return None
    return "/".join(parts)


def pack_files(files: dict) -> bytes:
    """Serialize ``{rel_path: bytes}`` into a deterministic binary container."""
    items = []
    for raw_name, raw_data in files.items():
        rel = _normal_rel(str(raw_name))
        if rel is None:
            raise BundleError("unsafe file name in site bundle: %r" % (raw_name,))
        items.append((rel, bytes(raw_data)))
    items.sort(key=lambda item: item[0])
    parts = [struct.pack(">I", len(items))]
    for rel, data in items:
        name = rel.encode("utf-8")
        if len(name) > 0xFFFF:
            raise BundleError("file name too long: %s" % rel)
        parts.append(struct.pack(">HI", len(name), len(data)))
        parts.append(name)
        parts.append(data)
    return b"".join(parts)


def unpack_files(payload: bytes) -> dict:
    """Parse the binary container back into ``{rel_path: bytes}``."""
    if len(payload) < 4:
        raise BundleError("site bundle payload is truncated")
    (count,) = struct.unpack_from(">I", payload, 0)
    pos = 4
    files: dict = {}
    for _ in range(count):
        if pos + 6 > len(payload):
            raise BundleError("site bundle entry header is truncated")
        name_len, data_len = struct.unpack_from(">HI", payload, pos)
        pos += 6
        if name_len == 0 or pos + name_len + data_len > len(payload):
            raise BundleError("site bundle entry is truncated")
        try:
            name = payload[pos:pos + name_len].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BundleError("site bundle entry name is not UTF-8") from exc
        pos += name_len
        rel = _normal_rel(name)
        if rel is None:
            raise BundleError("unsafe file name in site bundle: %r" % (name,))
        files[rel] = payload[pos:pos + data_len]
        pos += data_len
    if pos != len(payload):
        raise BundleError("site bundle payload has trailing data")
    return files


# ---------------------------------------------------------------------------
# encryption / decryption
# ---------------------------------------------------------------------------

def encrypt_files(files: dict, nonce: bytes | None = None) -> bytes:
    """Compress + encrypt ``{rel_path: bytes}`` into bundle bytes."""
    let = zlib.compress(pack_files(files), 9)
    tag = hashlib.sha256(let).digest()[:_TAG_LEN]
    if nonce is None:
        nonce = os.urandom(_NONCE_LEN)
    nonce = bytes(nonce)
    if len(nonce) != _NONCE_LEN:
        raise ValueError("bundle nonce must be %d bytes" % _NONCE_LEN)
    cipher = _xor_stream(let, _bundle_key(), nonce)
    return _MAGIC + nonce + tag + cipher


def decrypt_bundle(data) -> dict:
    """Decrypt bundle bytes back into ``{rel_path: bytes}`` (raises BundleError)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise BundleError("bundle data must be bytes")
    data = bytes(data)
    if len(data) < _HEADER_LEN or data[:len(_MAGIC)] != _MAGIC:
        raise BundleError("not a Loopayeh site bundle")
    nonce = data[len(_MAGIC):len(_MAGIC) + _NONCE_LEN]
    tag = data[len(_MAGIC) + _NONCE_LEN:_HEADER_LEN]
    cipher = data[_HEADER_LEN:]
    plain = _xor_stream(cipher, _bundle_key(), nonce)
    if hashlib.sha256(plain).digest()[:_TAG_LEN] != tag:
        raise BundleError("bundle integrity check failed")
    try:
        payload = zlib.decompress(plain)
    except Exception as exc:
        raise BundleError("bundle payload is corrupt") from exc
    return unpack_files(payload)


def load_bundle(path) -> dict | None:
    """Decrypt the bundle at *path*; None when missing or damaged (never raises)."""
    try:
        return decrypt_bundle(Path(path).read_bytes())
    except Exception:
        return None


# ---------------------------------------------------------------------------
# build-time packing helpers
# ---------------------------------------------------------------------------

def collect_dir(site_dir) -> dict:
    """Read every file under *site_dir* into ``{posix_rel_path: bytes}``."""
    root = Path(site_dir)
    if not root.is_dir():
        raise BundleError("site folder not found: %s" % root)
    files: dict = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        files[rel] = path.read_bytes()
    if SITE_MARKER not in files:
        raise BundleError("site folder has no %s: %s" % (SITE_MARKER, root))
    return files


def build_bundle(site_dir, out_path, nonce: bytes | None = None) -> Path:
    """Pack *site_dir* into an encrypted bundle at *out_path* (atomic write)."""
    files = collect_dir(site_dir)
    data = encrypt_files(files, nonce=nonce)
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, dest)
    return dest


# ---------------------------------------------------------------------------
# runtime loading + URL resolution
# ---------------------------------------------------------------------------

class SiteStore:
    """Decrypted (or dev-folder) site files held in memory."""

    def __init__(self, files: dict, source: str, root: str | None = None):
        self.files = files
        self.source = source          # "bundle" or "dir"
        self.root = root              # folder path in dir mode, else None

    def read(self, rel: str) -> bytes | None:
        return self.files.get(rel)


def load_site(search_dirs=None) -> SiteStore | None:
    """Prefer the encrypted bundle; fall back to a loose ``site/`` folder.

    Every directory in *search_dirs* is checked for ``sitebundle.bin`` first,
    then for ``site/index.html`` (development fallback when the bundle is
    missing or damaged).
    """
    if search_dirs is None:
        search_dirs = [Path(__file__).resolve().parent]
    bases = [Path(d) for d in search_dirs]
    for base in bases:
        candidate = base / SITE_BUNDLE
        if candidate.is_file():
            files = load_bundle(candidate)
            if files:
                return SiteStore(files, "bundle")
    for base in bases:
        folder = base / DEFAULT_SITE_DIR
        if (folder / SITE_MARKER).is_file():
            try:
                files = collect_dir(folder)
            except (OSError, BundleError):
                continue
            return SiteStore(files, "dir", str(folder))
    return None


def resolve_rel(files, pathname: str) -> str | None:
    """Map a PS5 User's Guide URL path to a key in *files* (or None)."""
    try:
        stripped = re.sub(r"^/document/[^/]+/ps5", "/document/en/ps5", pathname, count=1)
    except Exception:
        return None
    candidates = []
    if stripped.startswith("/document/"):
        candidates.append(stripped.lstrip("/"))
        candidates.append(stripped[len("/document/"):].lstrip("/"))
    else:
        candidates.append(stripped.lstrip("/"))
    short = re.sub(r"^/document/en/ps5(?=/|$)", "", stripped) or "/"
    candidates.append(short.lstrip("/"))

    for candidate in candidates:
        rel = _normal_rel(candidate)
        if rel is None:
            continue
        if rel in files:
            return rel
        index = rel.rstrip("/") + "/index.html"
        if index in files:
            return index
    if "index.html" in files:
        # "/" and "/document/en/ps5/" normalize to an empty relative path.
        for candidate in candidates:
            if not candidate.strip("/"):
                return "index.html"
    return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build the encrypted Loopayeh site bundle.")
    parser.add_argument("--site", default=DEFAULT_SITE_DIR, help="site folder to pack (default: site)")
    parser.add_argument("--out", default=SITE_BUNDLE, help="output bundle path (default: sitebundle.bin)")
    args = parser.parse_args(argv)
    try:
        files = collect_dir(args.site)
        dest = build_bundle(args.site, args.out)
    except (OSError, BundleError) as exc:
        print("sitebundle: ERROR: %s" % exc, file=sys.stderr)
        return 1
    total = sum(len(v) for v in files.values())
    print("sitebundle: %d files, %d bytes -> %s (%d bytes)" % (
        len(files), total, dest, dest.stat().st_size))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
