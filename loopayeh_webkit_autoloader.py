#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Loopayeh WebKit Autoloader - offline DNS + HTTPS autoloader for the PS5 User's Guide method.

Serves the bundled exploit page from your PC so a PS5 can load it from
Settings -> User's Guide, the same way itsPLK's ps5-webkit-autoloader PC tool does:

  * DNS   (UDP 53)  answers manuals.playstation.net with this PC's LAN IP
                    (Sony/PSN domains are blocked, everything else is
                    forwarded to an upstream resolver).
  * HTTPS (TCP 443) serves the bundled page with the bundled self-signed
                    certificate for manuals.playstation.net.
  * HTTP  (TCP 80)  serves payloads (Payload Manager) over plain HTTP so the
                    PS5's elfldr can download them without touching the
                    internet.

Credit: the jailbreak chain is ElNino by BreadJS, Ascend & GK1899 (GPL-3.0).

Set the PS5's Primary DNS to this PC's IP and open the User's Guide.
"""

from __future__ import annotations

import argparse
import ctypes
import http.server
import ipaddress
import json
import os
import re
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.parse
from collections import deque

import sitebundle

APP_NAME = "Loopayeh WebKit Autoloader"
APP_VERSION = "1.00"

GUIDE_MATCH = "manuals.playstation"
BLOCK_MATCHES = ("playstation", "sonyentertainmentnetwork", "scea", "scee", "sony")

GITHUB_PM_URL = "https://raw.githubusercontent.com/BreadJS/elnino/main/payloads/pldmgr_v0.6.6.elf"
PM_REL_PATH = "loopayeh/payloads/loopayeh-installer.elf"
PM_FILE_NAME = "loopayeh-installer.elf"

MIME = {
    ".css": "text/css; charset=utf-8",
    ".elf": "application/octet-stream",
    ".htm": "text/html; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".ico": "image/x-icon",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".pem": "application/x-pem-file",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".txt": "text/plain; charset=utf-8",
    ".wasm": "application/wasm",
}

# --------------------------------------------------------------------------
# Console helpers (colors, layout, live status)
# --------------------------------------------------------------------------

def _setup_stdio() -> None:
    """Use UTF-8 on redirected streams so box drawing chars never crash."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    _enable_ansi()


def _enable_ansi() -> bool:
    """Turn on VT100 escape processing in the Windows console."""
    if os.name != "nt":
        return True
    try:
        k32 = ctypes.windll.kernel32
        handle = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if k32.GetConsoleMode(handle, ctypes.byref(mode)):
            k32.SetConsoleMode(handle, mode.value | 0x0004)
            return True
    except Exception:
        pass
    return False


def _stdout_is_tty() -> bool:
    try:
        return bool(sys.stdout is not None and sys.stdout.isatty())
    except Exception:
        return False


def _color_enabled() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if not _enable_ansi():
        return False
    force = os.environ.get("FORCE_COLOR")
    if force is not None and force not in ("", "0"):
        return True
    return _stdout_is_tty()


COLOR = _color_enabled()
ANIMATION = _stdout_is_tty()

THEMES = {
    "cyan":   {"accent": (56, 189, 248),  "accent2": (125, 211, 252), "value": (74, 222, 128)},
    "violet": {"accent": (167, 139, 250), "accent2": (196, 181, 253), "value": (74, 222, 128)},
    "green":  {"accent": (74, 222, 128),  "accent2": (134, 239, 172), "value": (253, 224, 71)},
    "amber":  {"accent": (251, 191, 36),  "accent2": (252, 211, 77),  "value": (74, 222, 128)},
    "pink":   {"accent": (244, 114, 182), "accent2": (249, 168, 212), "value": (74, 222, 128)},
}
THEME = dict(THEMES["cyan"])
T_TEXT = (226, 232, 240)
T_DIM = (148, 163, 184)
T_MUTED = (100, 116, 139)
T_BORDER = (71, 85, 105)
T_OK = (74, 222, 128)
T_WARN = (251, 191, 36)
T_ERR = (248, 113, 113)

C_DIM = "90"
C_CYAN = "36"
C_GREEN = "32"
C_YELLOW = "33"
C_RED = "31"
C_BOLD = "1"


def paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def fg(text, rgb, bold: bool = False, dim: bool = False) -> str:
    if not COLOR:
        return text
    codes = []
    if bold:
        codes.append("1")
    if dim:
        codes.append("2")
    codes.append(f"38;2;{rgb[0]};{rgb[1]};{rgb[2]}")
    return f"\033[{';'.join(codes)}m{text}\033[0m"


def bg_fg(text, bg_rgb, fg_rgb, bold: bool = False) -> str:
    if not COLOR:
        return text
    codes = (["1"] if bold else []) + [
        f"48;2;{bg_rgb[0]};{bg_rgb[1]};{bg_rgb[2]}",
        f"38;2;{fg_rgb[0]};{fg_rgb[1]};{fg_rgb[2]}",
    ]
    return f"\033[{';'.join(codes)}m{text}\033[0m"


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def vlen(text: str) -> int:
    """Visible width of a string, ignoring ANSI codes and wide chars."""
    plain = _ANSI_RE.sub("", text)
    total = 0
    for ch in plain:
        if unicodedata.combining(ch):
            continue
        total += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return total


def pad_right(text: str, width: int) -> str:
    return text + " " * max(0, width - vlen(text))


def shorten(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 1:
        return text[:limit]
    return text[: limit - 1] + "…"


def compact_url(url: str, limit: int = 58) -> str:
    """Shorten a long URL in the middle (keeps scheme+host and file name)."""
    if len(url) <= limit:
        return url
    match = re.match(r"^(https?://[^/]+)(/.*/)?([^/]+)$", url)
    if match:
        candidate = f"{match.group(1)}/…/{match.group(3)}"
        if len(candidate) <= limit:
            return candidate
    return shorten(url, limit)


def _panel_lines(title, rows, width: int = 72):
    """Build a rounded box as styled lines (without printing)."""
    accent = THEME["accent"]
    inner = width - 4
    lines = []
    if title:
        rest = max(0, width - 5 - vlen(title))
        lines.append(fg("╭─ ", T_BORDER) + fg(title, accent, bold=True) + fg(" " + "─" * rest + "╮", T_BORDER))
    else:
        lines.append(fg("╭" + "─" * (width - 2) + "╮", T_BORDER))
    for row in rows:
        lines.append(fg("│", T_BORDER) + " " + pad_right(row, inner) + " " + fg("│", T_BORDER))
    lines.append(fg("╰" + "─" * (width - 2) + "╯", T_BORDER))
    return lines


def _panel(title, rows, width: int = 72) -> None:
    """Print a rounded box; rows are ANSI-styled strings."""
    for line in _panel_lines(title, rows, width):
        out(line)


def _term_size():
    try:
        size = shutil.get_terminal_size((120, 30))
        return max(40, int(size.columns)), max(10, int(size.lines))
    except Exception:
        return 120, 30


def _clip_visible(text: str, maxw: int) -> str:
    """Cut a styled string to maxw visible columns (ANSI-aware)."""
    if maxw <= 0:
        return ""
    if vlen(text) <= maxw:
        return text
    res = []
    width = 0
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\x1b":
            m = _ANSI_RE.match(text, i)
            if m:
                res.append(m.group(0))
                i = m.end()
                continue
        ch = text[i]
        cw = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else (0 if unicodedata.combining(ch) else 1)
        if width + cw > maxw - 1:
            break
        res.append(ch)
        width += cw
        i += 1
    return "".join(res) + "…\x1b[0m"


_print_lock = threading.Lock()
_STATUS = {"enabled": False, "visible": False, "frame": 0, "text": "Waiting for the PS5..."}
_LOG = deque(maxlen=500)
_DASH = {
    "active": False, "mode": "idle", "cols": 0, "rows": 0,
    "log_rows": 0, "log_width": 72, "log_inner": 68, "ip": "",
    "other_ips": [], "args": None, "upstreams": [], "payload_url": None,
    "state": {"dns": False, "https": False, "http": False},
}


def _write_raw(seq: str) -> None:
    try:
        sys.stdout.write(seq)
        sys.stdout.flush()
    except Exception:
        pass


def out(text: str = "") -> None:
    with _print_lock:
        if _STATUS.get("visible"):
            try:
                sys.stdout.write("\r\x1b[2K")
                sys.stdout.flush()
            except Exception:
                pass
            _STATUS["visible"] = False
        try:
            print(text, flush=True)
        except Exception:
            pass


def set_status_text(text: str) -> None:
    _STATUS["text"] = text


def _status_seq() -> str:
    rows = _DASH.get("rows") or _term_size()[1]
    frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    frame = frames[_STATUS["frame"] % len(frames)]
    return f"\x1b[{rows};1H\x1b[2K  " + fg(frame, THEME["accent"], bold=True) + " " + fg(_STATUS["text"], T_TEXT)


def tick_status() -> None:
    if not (_STATUS.get("enabled") and _DASH.get("active")):
        return
    with _print_lock:
        cols, rows = _term_size()
        _STATUS["frame"] += 1
        if (cols, rows) != (_DASH.get("cols"), _DASH.get("rows")):
            _DASH["cols"], _DASH["rows"] = cols, rows
            _write_raw(_build_live_screen() if _DASH.get("mode") == "live" else _build_idle_screen())
        else:
            _write_raw(_status_seq())


def _emit_log_lines(lines) -> None:
    """Add styled lines to the log view (dashboard TTY) or print them (plain mode)."""
    lines = list(lines)
    if not lines:
        return
    if _DASH.get("active"):
        with _print_lock:
            for line in lines:
                _LOG.append(line)
            if _DASH.get("mode") == "idle":
                _DASH["mode"] = "live"
                _write_raw(_build_live_screen())
            else:
                _write_raw(_build_log_rows_sequence())
        return
    for line in lines:
        out(("  " + line) if line else "")


def log_line(kind: str, message: str) -> None:
    stamp = time.strftime("%H:%M:%S")
    tag = f"[{kind:<5}]"
    tag_colors = {"DNS": (56, 189, 248), "HTTPS": (74, 222, 128), "HTTP": (251, 191, 36)}
    tag_rgb = tag_colors.get(kind.strip(), T_DIM)
    _emit_log_lines([f"{fg(stamp, T_MUTED)} {fg(tag, tag_rgb, bold=True)} {message}"])


def set_title(title: str) -> None:
    if os.name == "nt":
        try:
            ctypes.windll.kernel32.SetConsoleTitleW(title)
        except Exception:
            pass


class FirstSeen:
    """Thread-safe helper to log each distinct event once."""

    def __init__(self) -> None:
        self._seen = set()
        self._lock = threading.Lock()

    def first(self, key) -> bool:
        with self._lock:
            if key in self._seen:
                return False
            self._seen.add(key)
            return True


# --------------------------------------------------------------------------
# Network helpers
# --------------------------------------------------------------------------

def _is_usable_lan_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.version == 4 and addr.is_private and not addr.is_loopback and not addr.is_link_local


def detect_lan_ip():
    """Return (primary_ip, candidate_private_ips)."""
    routed = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))  # no packet is sent; just picks the default route
            routed = s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        routed = None

    candidates = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addr = info[4][0]
            if addr not in candidates and _is_usable_lan_ip(addr):
                candidates.append(addr)
    except OSError:
        pass

    if routed and _is_usable_lan_ip(routed):
        if routed in candidates:
            candidates.remove(routed)
        candidates.insert(0, routed)
        return routed, candidates
    if candidates:
        return candidates[0], candidates
    if routed and routed != "0.0.0.0":
        return routed, []
    return "127.0.0.1", []


def detect_gateway():
    """Best-effort IPv4 default gateway detection on Windows."""
    if os.name != "nt":
        return None
    try:
        res = subprocess.run(
            ["route", "print", "-4", "0.0.0.0"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
        )
    except Exception:
        return None
    for line in (res.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            gw = parts[2]
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", gw) and gw != "0.0.0.0":
                return gw
    return None


def resolve_upstreams(spec: str):
    spec = (spec or "").strip()
    if spec.lower() in ("none", "off", "block", "-"):
        return []
    servers = []

    def add(value: str) -> None:
        value = value.strip()
        if value and value not in servers and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", value):
            servers.append(value)

    if spec.lower() == "auto":
        gw = detect_gateway()
        if gw:
            add(gw)
        add("1.1.1.1")
        add("8.8.8.8")
    else:
        for part in spec.split(","):
            add(part)
    return servers


# --------------------------------------------------------------------------
# DNS server (UDP)
# --------------------------------------------------------------------------

DNS_ANSWER_FLAGS = 0x8580   # QR=1 AA=1 RD=1 RA=1, NOERROR
DNS_NXDOMAIN_FLAGS = 0x8183  # QR=1 RD=1 RA=1, NXDOMAIN
QTYPE_A = 1
QTYPE_AAAA = 28
QTYPE_HTTPS = 65
QTYPE_ANY = 255
QCLASS_IN = 1


def read_dns_name(packet: bytes, offset: int):
    labels = []
    pos = offset
    end = None
    jumps = 0
    while True:
        if pos >= len(packet):
            raise ValueError("truncated name")
        length = packet[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                raise ValueError("truncated pointer")
            if end is None:
                end = pos + 2
            jumps += 1
            if jumps > 16:
                raise ValueError("compression loop")
            pos = ((length & 0x3F) << 8) | packet[pos + 1]
            continue
        if length & 0xC0:
            raise ValueError("unsupported label")
        if pos + 1 + length > len(packet):
            raise ValueError("truncated label")
        labels.append(packet[pos + 1: pos + 1 + length].decode("ascii", "replace"))
        pos += length + 1
    return ".".join(labels), (end if end is not None else pos)


def parse_dns_query(data: bytes):
    if len(data) < 12:
        return None
    ident, flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if flags & 0x8000:            # a response, not a query
        return None
    if ((flags >> 11) & 0x0F) != 0:  # only standard queries
        return None
    if qdcount != 1:
        return None
    name, end = read_dns_name(data, 12)
    if end + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[end:end + 4])
    question = data[12:end + 4]
    return ident, name.rstrip(".").lower(), qtype, qclass, question


def dns_packet(ident: int, flags: int, questions: int, answers: int, question: bytes, answer: bytes = b"") -> bytes:
    header = struct.pack("!HHHHHH", ident, flags, questions, answers, 0, 0)
    return header + question + answer


def dns_a(ident: int, question: bytes, ip: str) -> bytes:
    record = struct.pack("!HHHIH", 0xC00C, QTYPE_A, QCLASS_IN, 60, 4) + socket.inet_aton(ip)
    return dns_packet(ident, DNS_ANSWER_FLAGS, 1, 1, question, record)


def dns_empty(ident: int, question: bytes) -> bytes:
    return dns_packet(ident, DNS_ANSWER_FLAGS, 1, 0, question)


def dns_nxdomain(ident: int, question: bytes) -> bytes:
    return dns_packet(ident, DNS_NXDOMAIN_FLAGS, 1, 0, question)


class DnsServer:
    """UDP DNS server: spoofs the PS5 User's Guide domain to this PC."""

    def __init__(self, bind: str, port: int, ip: str, upstreams):
        self.bind = bind
        self.port = port
        self.ip = ip
        self.upstreams = list(upstreams)
        self.seen = FirstSeen()
        self.stop_event = threading.Event()
        self.shared = False
        self.sock = self._bind_socket(bind, port)
        self.sock.settimeout(0.5)

    def _bind_socket(self, bind: str, port: int):
        # First try an exclusive bind.
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((bind, port))
            return sock
        except OSError as first_exc:
            sock.close()

        # Port busy. On Windows this is almost always the Internet Connection
        # Sharing service (SharedAccess, PID = svchost) which permanently holds
        # UDP 53 while it is running. Windows lets a later socket with
        # SO_REUSEADDR bind the same address/port and receive the unicast
        # queries, so share the port instead of failing.
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind, port))
            self.shared = True
            return sock
        except OSError:
            sock.close()
            raise first_exc

    def close(self) -> None:
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(data, addr), daemon=True).start()

    def _send(self, payload: bytes, addr) -> None:
        try:
            self.sock.sendto(payload, addr)
        except OSError:
            pass

    def _handle(self, data: bytes, addr) -> None:
        try:
            query = parse_dns_query(data)
            if query is None:
                return
            ident, name, qtype, qclass, question = query
            if qclass != QCLASS_IN:
                return

            if GUIDE_MATCH in name:
                if qtype in (QTYPE_A, QTYPE_ANY):
                    self._send(dns_a(ident, question, self.ip), addr)
                else:
                    # AAAA / HTTPS / etc: empty NOERROR so clients fall back to IPv4
                    self._send(dns_empty(ident, question), addr)
                if self.seen.first(("guide", name)):
                    log_line("DNS", f"{name} -> {fg(self.ip, THEME['value'], bold=True)}  (spoofed for PS5 at {addr[0]})")
                    set_status_text("PS5 found - open the User's Guide on the console")
                return

            if any(token in name for token in BLOCK_MATCHES):
                self._send(dns_nxdomain(ident, question), addr)
                if self.seen.first(("block", name)):
                    log_line("DNS", f"{name} -> NXDOMAIN (Sony/PSN blocked)")
                return

            response = self._forward(data)
            if response is not None:
                self._send(response, addr)
            else:
                self._send(dns_nxdomain(ident, question), addr)
                if self.seen.first(("miss", name)):
                    log_line("DNS", f"{name} -> NXDOMAIN (no upstream answer)")
        except Exception as exc:  # keep the DNS thread alive no matter what
            if self.seen.first(("err", str(exc))):
                log_line("DNS", paint(f"query error: {exc}", C_YELLOW))

    def _forward(self, data: bytes):
        for upstream in self.upstreams:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2.0)
            try:
                sock.sendto(data, (upstream, 53))
                response, _ = sock.recvfrom(4096)
                if response:
                    return response
            except OSError:
                continue
            finally:
                sock.close()
        return None


# --------------------------------------------------------------------------
# HTTP / HTTPS file server
# --------------------------------------------------------------------------

class AutoloaderContext:
    def __init__(self, store, tag: str, payload_url=None):
        self.store = store
        self.tag = tag
        self.payload_url = payload_url
        self.seen = FirstSeen()


class AutoloaderHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = False  # fail loudly on port conflicts instead of silently sharing

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, OSError, EOFError)):
            # Aborted/probing connections and failed handshakes are normal.
            try:
                ctx = getattr(self, "ctx", None)
                if ctx is not None and isinstance(exc, ssl.SSLError):
                    if ctx.seen.first(("tls", client_address[0], str(exc))):
                        log_line(ctx.tag, paint(f"TLS handshake from {client_address[0]} failed: {exc}", C_DIM))
            except Exception:
                pass
            return
        super().handle_error(request, client_address)


def _within(root: str, path: str) -> bool:
    try:
        r = os.path.abspath(root)
        p = os.path.abspath(path)
        if os.name == "nt":
            r = r.lower()
            p = p.lower()
        return p == r or p.startswith(r + os.sep)
    except Exception:
        return False


def resolve_file(root: str, pathname: str):
    """Map a PS5 User's Guide URL path to a file in the bundled site."""
    stripped = re.sub(r"^/document/[^/]+/ps5", "/document/en/ps5", pathname, count=1)
    candidates = []
    if stripped.startswith("/document/"):
        candidates.append(os.path.join(root, stripped.lstrip("/")))
        candidates.append(os.path.join(root, stripped[len("/document/"):].lstrip("/")))
    else:
        candidates.append(os.path.join(root, stripped.lstrip("/")))
    short = re.sub(r"^/document/en/ps5(?=/|$)", "", stripped) or "/"
    candidates.append(os.path.join(root, short.lstrip("/")))

    for candidate in candidates:
        if not _within(root, candidate):
            continue
        try:
            if os.path.isfile(candidate):
                return candidate
            if os.path.isdir(candidate):
                index = os.path.join(candidate, "index.html")
                if os.path.isfile(index):
                    return index
        except OSError:
            pass
    return None


class AutoloaderHTTPHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LoopayehWebKitAutoloader/1.0"

    def version_string(self):
        return self.server_version

    def log_message(self, fmt, *args):  # silence the default stderr access log
        pass

    @property
    def ctx(self) -> AutoloaderContext:
        return self.server.ctx  # type: ignore[attr-defined]

    # -- helpers -----------------------------------------------------------
    def _write(self, status: int, body: bytes, content_type, head_only: bool = False, extra_headers=None) -> None:
        try:
            self.send_response(status)
            if content_type:
                self.send_header("Content-Type", content_type)
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            if status != 204:
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
                self.send_header("Pragma", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            if body and not head_only and self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            self.close_connection = True

    def _text(self, status: int, text: str, head_only: bool = False) -> None:
        self._write(status, text.encode("utf-8"), "text/plain; charset=utf-8", head_only)

    # -- methods -----------------------------------------------------------
    def do_GET(self):
        self._serve(head_only=False)

    def do_HEAD(self):
        self._serve(head_only=True)

    def do_POST(self):
        ctx = self.ctx
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        chunks = []
        remaining = min(max(length, 0), 65536)
        while remaining > 0:
            try:
                chunk = self.rfile.read(min(65536, remaining))
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        body = b"".join(chunks).decode("utf-8", "replace")
        body = re.sub(r"\s+", " ", body)[:800]
        log_line(ctx.tag, f"POST {self.path} {length} {body}")
        self._write(204, b"", None)

    def _serve(self, head_only: bool) -> None:
        ctx = self.ctx
        tag = ctx.tag
        client = self.client_address[0] if self.client_address else "?"

        try:
            split = urllib.parse.urlsplit(self.path)
            pathname = urllib.parse.unquote(split.path)
        except Exception:
            self._text(400, "bad request", head_only)
            return
        if not pathname.startswith("/"):
            pathname = "/" + pathname

        # /document/en/ps5 -> /document/en/ps5/ so relative URLs resolve correctly
        if re.match(r"^/document/[^/]+/ps5$", pathname):
            location = pathname + "/" + (("?" + split.query) if split.query else "")
            log_line(tag, f"{self.command} {pathname} 302 -> {location} ({client})")
            self._write(302, b"", None, extra_headers={"Location": location})
            return

        # The bundled page asks the autoloader where to download the installer ELF.
        if pathname == "/__loopayeh_autoloader_info.json":
            info = {}
            if ctx.payload_url:
                info["installer_url"] = ctx.payload_url
            body = json.dumps(info).encode("utf-8")
            log_line(tag, f"{self.command} {pathname} 200 autoloader info -> {ctx.payload_url or 'default'} ({client})")
            self._write(200, body, "application/json; charset=utf-8", head_only)
            return

        rel = sitebundle.resolve_rel(ctx.store.files, pathname)
        if not rel:
            log_line(tag, f"{self.command} {pathname} 404 ({client})")
            self._text(404, "not found", head_only)
            return

        body = ctx.store.read(rel)
        if body is None:
            log_line(tag, f"{self.command} {pathname} 404 ({client})")
            self._text(404, "not found", head_only)
            return

        # Point the PS5's elfldr at our own HTTP payload instead of GitHub raw
        if rel == "src/main.js" and ctx.payload_url:
            body = body.replace(GITHUB_PM_URL.encode("utf-8"), ctx.payload_url.encode("utf-8"))

        content_type = MIME.get(os.path.splitext(rel)[1].lower(), "application/octet-stream")
        log_line(tag, f"{self.command} {pathname} 200 {rel} ({client})")

        if rel == "index.html" and ctx.seen.first(("guide", client)):
            ua = self.headers.get("User-Agent", "")
            match = re.search(r"PlayStation 5/[0-9.]+", ua) or re.search(r"PlayStation[^;)]*", ua)
            who = match.group(0) if match else (ua[:48] or "browser")
            set_status_text("Exploit page served - the chain is running on the PS5")
            _emit_log_lines([
                "",
                bg_fg(" PS5 ", THEME["accent"], (9, 13, 20), bold=True)
                + " "
                + fg(f"User's Guide opened from {client}", T_TEXT, bold=True)
                + fg(f"  ({who})", T_DIM),
                fg("Exploit page served - the chain is running on the PS5.", THEME["accent2"]),
                fg("Watch the Logs panel on the PS5 screen.", T_DIM),
                "",
            ])

        if rel == PM_REL_PATH:
            set_status_text("Loopayeh installer is loading on the PS5...")

        self._write(200, body, content_type, head_only)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

EXAMPLES = """examples:
  loopayeh-webkit-autoloader.exe
      normal use: auto-detect the LAN IP, DNS on UDP 53, HTTPS on 443, HTTP on 80
  loopayeh-webkit-autoloader.exe --ip 192.168.1.50
      pick the PC IP the PS5 should connect to (when you have several adapters)
  loopayeh-webkit-autoloader.exe --dns-port 5353 --https-port 8443 --http-port 8080
      alternate ports (for local testing only; the PS5 needs 53/443/80)
  loopayeh-webkit-autoloader.exe --no-dns --no-https --http-port 8123
      HTTP-only local preview in a PC browser: http://127.0.0.1:8123/
  loopayeh-webkit-autoloader.exe --add-firewall
      (as Administrator) add Windows Firewall rules for UDP 53, TCP 80, TCP 443
  loopayeh-webkit-autoloader.exe --theme violet
      change the console accent color (cyan, violet, green, amber, pink)
  loopayeh-webkit-autoloader.exe --no-color --no-animation
      plain output without colors or the live status spinner
"""


def parse_args(argv):
    env_theme = os.environ.get("LOOPAYEH_THEME", "cyan").strip().lower()
    if env_theme not in THEMES:
        env_theme = "cyan"
    parser = argparse.ArgumentParser(
        prog="loopayeh-webkit-autoloader",
        description="Loopayeh WebKit Autoloader - DNS + HTTPS autoloader for the PS5 User's Guide method. "
                    "Credits: ElNino jailbreak chain by BreadJS, Ascend & GK1899.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=EXAMPLES,
    )
    parser.add_argument("--ip", help="LAN IP advertised to the PS5 (default: auto-detect)")
    parser.add_argument("--bind", default="0.0.0.0", help="address to bind listeners on (default: 0.0.0.0)")
    parser.add_argument("--dns-port", type=int, default=53, help="UDP port for the DNS server (default: 53)")
    parser.add_argument("--https-port", type=int, default=443, help="TCP port for the HTTPS server (default: 443)")
    parser.add_argument("--http-port", type=int, default=80, help="TCP port for the HTTP payload server (default: 80)")
    parser.add_argument("--no-dns", action="store_true", help="do not start the DNS server")
    parser.add_argument("--no-https", action="store_true", help="do not start the HTTPS server")
    parser.add_argument("--no-http", action="store_true", help="do not start the HTTP server")
    parser.add_argument(
        "--upstream",
        default="auto",
        help="upstream DNS for non-blocked domains: comma separated IPs, 'auto' "
             "(gateway + 1.1.1.1 + 8.8.8.8) or 'none' to block all other domains",
    )
    parser.add_argument(
        "--payload",
        choices=("local", "github"),
        default="local",
        help="where the PS5 loads Payload Manager from: local HTTP server (default) or GitHub raw",
    )
    parser.add_argument("--cert", help="PEM file with certificate + private key (default: bundled cert)")
    parser.add_argument(
        "--theme",
        choices=tuple(THEMES.keys()),
        default=env_theme,
        help="console accent color theme (default: cyan; env LOOPAYEH_THEME also works)",
    )
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    parser.add_argument("--no-animation", action="store_true", help="disable the live status spinner")
    parser.add_argument(
        "--add-firewall",
        action="store_true",
        help="(Windows, Administrator) add inbound firewall rules for 53/80/443 and exit",
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    return parser.parse_args(argv)


def bundle_dir() -> str:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return sys._MEIPASS  # type: ignore[attr-defined]
    return os.path.dirname(os.path.abspath(__file__))


def site_search_dirs():
    """Folders searched for sitebundle.bin / loose site/ (frozen first, then source)."""
    dirs = []
    for candidate in (bundle_dir(), os.path.dirname(os.path.abspath(__file__))):
        if candidate and candidate not in dirs:
            dirs.append(candidate)
    return dirs


def add_firewall_rules(dns_port: int, http_port: int, https_port: int) -> int:
    if os.name != "nt":
        out("Firewall rules are only supported on Windows.")
        return 1
    rules = [
        ("Loopayeh WebKit Autoloader - DNS", "UDP", dns_port),
        ("Loopayeh WebKit Autoloader - HTTP", "TCP", http_port),
        ("Loopayeh WebKit Autoloader - HTTPS", "TCP", https_port),
    ]
    ok = True
    for name, proto, port in rules:
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={name}", "dir=in", "action=allow",
            f"protocol={proto}", f"localport={port}", "profile=any",
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        except Exception as exc:
            out(paint(f"Failed to run netsh: {exc}", C_RED))
            return 1
        if res.returncode != 0:
            ok = False
            out(paint(f"Failed to add rule '{name}': {(res.stdout + ' ' + res.stderr).strip()}", C_RED))
        else:
            out(paint(f"Added firewall rule: {name} ({proto} {port})", C_GREEN))
    if not ok:
        out("Run this from an Administrator command prompt (right-click > Run as administrator).")
        return 1
    out("Firewall rules added.")
    return 0


def make_ssl_context(cert_path: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_path)
    return ctx


def _header_lines(width: int = 72):
    accent = THEME["accent"]
    accent2 = THEME["accent2"]
    logo = ["██    ", "██    ", "█████ "]
    badge = bg_fg(f" v{APP_VERSION} ", accent, (9, 13, 20), bold=True)
    rows = [
        fg(logo[0], T_TEXT, bold=True) + "  " + fg("Loopayeh WebKit Autoloader", T_TEXT, bold=True) + "  " + badge,
        fg(logo[1], T_TEXT, bold=True) + "  " + fg("PS5 User's Guide", accent2, bold=True) + fg("  ·  DNS + HTTPS  ·  FW 14.00-14.42", T_TEXT),
        fg(logo[2], T_TEXT, bold=True) + "  " + fg("ElNino exploit chain by BreadJS, Ascend & GK1899", T_DIM),
    ]
    return _panel_lines(None, rows, width)


def _connection_lines(ip, other_ips, args, upstreams, payload_url, state, width: int = 72):
    accent2 = THEME["accent2"]
    value = THEME["value"]
    lw = 9

    def lab(text):
        return fg(pad_right(text, lw), accent2, bold=True)

    pad = " " * lw
    rows = []
    row = lab("LAN IP") + fg(ip, value, bold=True)
    if other_ips:
        row += fg("   other: " + ", ".join(other_ips), T_DIM)
    rows.append(row)

    if state["dns"]:
        rows.append(
            lab("DNS") + fg("UDP " + str(args.dns_port), T_TEXT) + fg("  →  ", T_DIM)
            + fg("manuals.playstation.net", T_TEXT) + fg(" = ", T_DIM) + fg(ip, value, bold=True)
        )
        if upstreams:
            rows.append(pad + fg("Sony/PSN blocked  ·  " + ", ".join(upstreams), T_DIM))
        else:
            rows.append(pad + fg("Sony/PSN blocked  ·  all other domains blocked", T_DIM))
        if state.get("dns_shared"):
            rows.append(lab("ICS") + fg("port 53 was busy - shared successfully", T_DIM))
    else:
        rows.append(lab("DNS") + fg("disabled", T_WARN))

    if state["https"]:
        rows.append(lab("HTTPS") + fg("TCP " + str(args.https_port), T_TEXT) + fg("  →  ", T_DIM) + fg("cert for manuals.playstation.net", T_TEXT))
    else:
        rows.append(lab("HTTPS") + fg("disabled", T_WARN))

    if state["http"]:
        rows.append(lab("HTTP") + fg("TCP " + str(args.http_port), T_TEXT) + fg("  →  ", T_DIM) + fg("payload server for elfldr", T_TEXT))
    else:
        rows.append(lab("HTTP") + fg("disabled", T_WARN))

    if payload_url:
        rows.append(lab("Payload") + fg(compact_url(payload_url, 58), value))
    else:
        rows.append(lab("Payload") + fg(shorten(GITHUB_PM_URL, 34), T_DIM) + fg("  (needs internet)", T_DIM))

    rows.append(lab("Page") + fg("Loopayeh WebKit Autoloader  ·  embedded in this exe", T_TEXT))
    return _panel_lines("CONNECTION", rows, width)


def _steps_lines(ip, width: int = 72):
    accent = THEME["accent"]
    accent2 = THEME["accent2"]
    value = THEME["value"]

    def step(num, text):
        return fg(f"{num}. ", accent, bold=True) + fg(text, T_TEXT)

    def note(text):
        return fg("   " + text, T_DIM)

    rows = [
        step(1, "Settings > Network > Set Up Internet Connection"),
        note("> Advanced Settings > DNS Settings > Manual"),
        fg("     Primary DNS  ", accent2, bold=True) + fg("→  ", T_DIM) + fg(ip, value, bold=True)
        + fg("    Secondary  ", accent2, bold=True) + fg("0.0.0.0", T_TEXT),
        step(2, "Settings > User's Guide  ·  page opens, chain starts by itself"),
        step(3, "Page didn't load? Reopen User's Guide · accept cert warning"),
        step(4, "When Payload Manager loads: DNS back to Automatic & reboot PS5"),
    ]
    return _panel_lines("ON THE PS5", rows, width)


def _footer_line():
    return "  " + fg("Keep this window open  ·  allow through Windows Firewall  ·  Ctrl+C to stop", T_DIM)


def _startup_lines(cols, rows, ip, other_ips, args, upstreams, payload_url, state):
    width = 72
    header = _header_lines(width)
    conn = _connection_lines(ip, other_ips, args, upstreams, payload_url, state, width)
    footer = [_footer_line()]
    if state["dns"] and state["https"]:
        extra = _steps_lines(ip, width)
    elif state["http"]:
        extra = _panel_lines("LOCAL PREVIEW", [
            fg("Open in a PC browser  ", THEME["accent2"], bold=True)
            + fg(f"http://127.0.0.1:{args.http_port}/", THEME["value"], bold=True),
        ], width)
    else:
        extra = []
    for candidate in (header + conn + extra + footer, header + conn + footer, header + footer):
        if len(candidate) <= rows - 1:
            return candidate
    return header


def _dash_hint_line():
    accent = THEME["accent"]
    value = THEME["value"]
    return (
        "  " + fg("PS5", accent, bold=True)
        + fg("  Network > DNS Manual: ", T_DIM) + fg(_DASH.get("ip", ""), value, bold=True)
        + fg("   then open User's Guide", T_DIM)
    )


def _log_row_parts():
    k = _DASH["log_rows"]
    inner = _DASH["log_inner"]
    entries = list(_LOG)[-k:]
    entries = [""] * (k - len(entries)) + entries
    parts = []
    for i in range(k):
        content = pad_right(_clip_visible(entries[i], inner), inner)
        row = 9 + i
        parts.append(f"\x1b[{row};1H" + fg("│", T_BORDER) + " " + content + " " + fg("│", T_BORDER) + "\x1b[K")
    return parts


def _build_log_rows_sequence():
    parts = ["\x1b[?2026h"] + _log_row_parts() + [_status_seq(), "\x1b[?2026l"]
    return "".join(parts)


def _build_live_screen():
    cols, rows = _term_size()
    _DASH["cols"], _DASH["rows"] = cols, rows
    width = min(max(72, cols - 6), 100)
    inner = width - 4
    k = max(1, rows - 10)
    _DASH["log_rows"] = k
    _DASH["log_width"] = width
    _DASH["log_inner"] = inner
    parts = ["\x1b[?2026h", "\x1b[2J\x1b[3J\x1b[H"]
    for i, line in enumerate(_header_lines(width)):
        parts.append(f"\x1b[{i + 1};1H" + _clip_visible(line, max(10, cols - 1)) + "\x1b[K")
    parts.append("\x1b[7;1H" + _clip_visible(_dash_hint_line(), max(10, cols - 1)) + "\x1b[K")
    title = "LIVE LOG"
    rest = max(0, width - 5 - len(title))
    parts.append("\x1b[8;1H" + fg("╭─ ", T_BORDER) + fg(title, THEME["accent"], bold=True) + fg(" " + "─" * rest + "╮", T_BORDER))
    parts.extend(_log_row_parts())
    parts.append(f"\x1b[{9 + k};1H" + fg("╰" + "─" * (width - 2) + "╯", T_BORDER))
    parts.append(_status_seq())
    parts.append("\x1b[?2026l")
    return "".join(parts)


def _build_idle_screen():
    cols, rows = _term_size()
    _DASH["cols"], _DASH["rows"] = cols, rows
    lines = _startup_lines(
        cols, rows, _DASH.get("ip", ""), _DASH.get("other_ips", []), _DASH.get("args"),
        _DASH.get("upstreams", []), _DASH.get("payload_url"), _DASH.get("state", {"dns": False, "https": False, "http": False}),
    )
    parts = ["\x1b[?2026h", "\x1b[2J\x1b[3J\x1b[H"]
    for i, line in enumerate(lines[: max(1, rows - 1)]):
        parts.append(f"\x1b[{i + 1};1H" + _clip_visible(line, max(10, cols - 1)) + "\x1b[K")
    parts.append(_status_seq())
    parts.append("\x1b[?2026l")
    return "".join(parts)


def print_banner(ip, other_ips, site_root, args, upstreams, payload_url, state):
    cols, rows = _term_size()
    for line in _startup_lines(cols, rows, ip, other_ips, args, upstreams, payload_url, state):
        out(_clip_visible(line, max(40, cols - 1)))


def main(argv=None) -> int:
    _setup_stdio()
    args = parse_args(sys.argv[1:] if argv is None else argv)

    global COLOR, THEME, ANIMATION
    if args.no_color:
        COLOR = False
    THEME = dict(THEMES[args.theme])
    ANIMATION = (not args.no_animation) and _stdout_is_tty()

    if args.add_firewall:
        return add_firewall_rules(args.dns_port, args.http_port, args.https_port)

    if os.name == "nt":
        set_title(f"{APP_NAME} v{APP_VERSION} - PS5 User's Guide autoloader")

    store = sitebundle.load_site(site_search_dirs())
    if store is None:
        out(paint("ERROR: bundled site files not found (sitebundle.bin or site/index.html missing).", C_RED))
        return 1

    cert_path = args.cert
    cert_temp_dir = None
    if cert_path:
        if not os.path.isfile(cert_path):
            out(paint(f"ERROR: certificate not found: {cert_path}", C_RED))
            return 1
    elif store.root:
        cert_path = os.path.join(store.root, "certs", "localhost.pem")
        if not os.path.isfile(cert_path):
            out(paint(f"ERROR: certificate not found: {cert_path}", C_RED))
            return 1
    else:
        pem = store.read("certs/localhost.pem")
        if not pem:
            out(paint("ERROR: certificate not found in the bundled site.", C_RED))
            return 1
        try:
            cert_temp_dir = tempfile.mkdtemp(prefix="loopayeh-cert-")
            cert_path = os.path.join(cert_temp_dir, "localhost.pem")
            with open(cert_path, "wb") as handle:
                handle.write(pem)
            try:
                os.chmod(cert_path, 0o600)
            except OSError:
                pass
        except OSError as exc:
            out(paint(f"ERROR: cannot stage bundled certificate: {exc}", C_RED))
            return 1

    if args.no_dns and args.no_https and args.no_http:
        out("Nothing to start: --no-dns, --no-https and --no-http are all set.")
        return 1

    primary_ip, candidates = detect_lan_ip()
    ip = args.ip or primary_ip
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
        out(paint(f"ERROR: invalid IPv4 address: {ip}", C_RED))
        return 1
    other_ips = [c for c in candidates if c != ip]
    upstreams = resolve_upstreams(args.upstream)

    servers = []
    dns_server = None
    state = {"dns": False, "https": False, "http": False}

    def cleanup():
        for srv in servers:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        if dns_server is not None:
            dns_server.close()
        if cert_temp_dir:
            # Only the single staged certificate file we created ourselves.
            try:
                os.remove(os.path.join(cert_temp_dir, "localhost.pem"))
            except OSError:
                pass
            try:
                os.rmdir(cert_temp_dir)
            except OSError:
                pass

    try:
        # ---- HTTPS (User's Guide) --------------------------------------
        https_ctx = AutoloaderContext(store, "HTTPS")
        if not args.no_https:
            try:
                ssl_ctx = make_ssl_context(cert_path)
                https_server = AutoloaderHTTPServer((args.bind, args.https_port), AutoloaderHTTPHandler)
                https_server.ctx = https_ctx
                https_server.socket = ssl_ctx.wrap_socket(https_server.socket, server_side=True)
            except OSError as exc:
                out(paint(f"ERROR: cannot start HTTPS on {args.bind}:{args.https_port} - {exc}", C_RED))
                out("       Port 443 is probably already in use (close any other PS5 autoloader app,")
                out("       such as itsPLK's ps5-webkit-autoloader or another Loopayeh WebKit")
                out("       Autoloader instance, then start Loopayeh WebKit Autoloader again).")
                out("       For a local test use:  loopayeh-webkit-autoloader.exe --no-dns --no-https --http-port 8123")
                return 1
            except ssl.SSLError as exc:
                out(paint(f"ERROR: TLS setup failed: {exc}", C_RED))
                return 1
            threading.Thread(
                target=https_server.serve_forever, kwargs={"poll_interval": 0.25},
                daemon=True, name="https",
            ).start()
            servers.append(https_server)
            state["https"] = True

        # ---- HTTP (local payload downloads for elfldr) ------------------
        http_ctx = AutoloaderContext(store, "HTTP ")
        if not args.no_http:
            try:
                http_server = AutoloaderHTTPServer((args.bind, args.http_port), AutoloaderHTTPHandler)
                http_server.ctx = http_ctx
                threading.Thread(
                    target=http_server.serve_forever, kwargs={"poll_interval": 0.25},
                    daemon=True, name="http",
                ).start()
                servers.append(http_server)
                state["http"] = True
            except OSError as exc:
                out(paint(
                    f"WARNING: HTTP port {args.http_port} unavailable ({exc}); "
                    "the PS5 will load Payload Manager from GitHub raw instead.", C_YELLOW))
                state["http"] = False

        # ---- Payload URL embedded into src/main.js at serve time --------
        payload_url = None
        if args.payload == "local" and state["http"]:
            port_part = "" if args.http_port == 80 else f":{args.http_port}"
            payload_url = f"http://{ip}{port_part}/{PM_REL_PATH}"
        https_ctx.payload_url = payload_url
        http_ctx.payload_url = payload_url

        # ---- DNS --------------------------------------------------------
        if not args.no_dns:
            try:
                dns_server = DnsServer(args.bind, args.dns_port, ip, upstreams)
            except OSError as exc:
                out(paint(f"ERROR: cannot bind DNS on {args.bind}:{args.dns_port} (UDP) - {exc}", C_RED))
                out("       Port 53 is probably already in use by another PS5 autoloader app")
                out("       (close it, then start Loopayeh WebKit Autoloader again).")
                cleanup()
                return 1
            threading.Thread(target=dns_server.run, daemon=True, name="dns").start()
            state["dns"] = True
            state["dns_shared"] = dns_server.shared

        _DASH.update({
            "ip": ip, "other_ips": other_ips, "args": args, "upstreams": upstreams,
            "payload_url": payload_url, "state": state,
        })
        if ANIMATION:
            # Interactive full-screen view: compact banner that fits the window,
            # then a pinned header + live log box so the branding never scrolls away.
            _DASH["active"] = True
            _DASH["mode"] = "idle"
            _STATUS["enabled"] = True
            with _print_lock:
                _write_raw(_build_idle_screen())
        else:
            print_banner(ip, other_ips, store, args, upstreams, payload_url, state)
            out()
            out("  " + fg("Waiting for the PS5...", T_DIM))
            out("")

        while True:
            if ANIMATION:
                tick_status()
                time.sleep(0.12)
            else:
                time.sleep(0.3)
    except KeyboardInterrupt:
        _STATUS["enabled"] = False
        if _DASH.get("active"):
            _DASH["active"] = False
            rows = _DASH.get("rows") or 30
            with _print_lock:
                _write_raw(f"\x1b[?2026l\x1b[{rows};1H\x1b[2K")
            out("  " + fg("Stopped Loopayeh WebKit Autoloader.", T_DIM))
        else:
            out("")
            out("  " + fg("Stopping Loopayeh WebKit Autoloader...", T_DIM))
    finally:
        cleanup()
    return 0


def _pause_if_double_clicked(code: int) -> None:
    """Keep the console window open on errors when launched by double-click."""
    if code == 0 or os.name != "nt":
        return
    try:
        interactive = sys.stdin is not None and sys.stdout is not None and sys.stdout.isatty()
    except Exception:
        interactive = False
    if interactive:
        try:
            input("\nPress Enter to close...")
        except Exception:
            pass


if __name__ == "__main__":
    try:
        _code = main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        out("")
        _code = 130
    except Exception as _exc:  # keep the window open with a readable message
        out(paint(f"FATAL: {_exc}", C_RED))
        _code = 1
    _pause_if_double_clicked(_code)
    sys.exit(_code)
