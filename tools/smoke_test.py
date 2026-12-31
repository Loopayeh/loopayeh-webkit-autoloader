#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Smoke test for Loopayeh WebKit Autoloader (works against loopayeh_webkit_autoloader.py or the built exe).

Usage:  python tools/smoke_test.py [path-to-exe-or-.py]
Starts the autoloader on high ports, talks DNS/HTTPS/HTTP to it and checks results.
"""

import http.client
import os
import random
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SITE = os.path.join(ROOT, "site")

DNS_PORT = 15353
HTTPS_PORT = 18443
HTTP_PORT = 18080

failures = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f"  -- {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def build_query(ident, name, qtype):
    header = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def udp_query(name, qtype, timeout=3.0):
    ident = random.randint(0, 65535)
    query = build_query(ident, name, qtype)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(query, ("127.0.0.1", DNS_PORT))
        data, _ = s.recvfrom(4096)
        return data
    finally:
        s.close()


def parse_response(data):
    ident, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    rcode = flags & 0x0F
    answers = []
    # skip question
    pos = 12
    while data[pos] != 0:
        if data[pos] & 0xC0 == 0xC0:
            pos += 2
            break
        pos += 1 + data[pos]
    else:
        pos += 1
    pos += 4  # qtype/qclass
    for _ in range(an):
        if data[pos] & 0xC0 == 0xC0:
            pos += 2
        else:
            while data[pos] != 0:
                pos += 1 + data[pos]
            pos += 1
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        rdata = data[pos:pos + rdlen]
        pos += rdlen
        if rtype == 1 and rdlen == 4:
            answers.append(socket.inet_ntoa(rdata))
        else:
            answers.append((rtype, rdata))
    return {"id": ident, "flags": flags, "rcode": rcode, "qd": qd, "an": an, "answers": answers}


def https_get(path, context):
    conn = http.client.HTTPSConnection("127.0.0.1", HTTPS_PORT, timeout=10, context=context)
    try:
        conn.request("GET", path, headers={"User-Agent": "Mozilla/5.0 (PlayStation; PlayStation 5/14.40) AppleWebKit/605.1"})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, dict(resp.getheaders()), body
    finally:
        conn.close()


def http_get(path):
    conn = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=10)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, dict(resp.getheaders()), body
    finally:
        conn.close()


def wait_port(port, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "loopayeh_webkit_autoloader.py")
    if target.lower().endswith(".py"):
        cmd = [sys.executable, target]
    else:
        cmd = [target]
    cmd += [
        "--ip", "127.0.0.1",
        "--dns-port", str(DNS_PORT),
        "--https-port", str(HTTPS_PORT),
        "--http-port", str(HTTP_PORT),
        "--upstream", "none",
    ]
    print("Starting:", " ".join(cmd))
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding="utf-8", errors="replace")
    lines = []

    def drain():
        for line in proc.stdout:
            lines.append(line.rstrip())

    t = threading.Thread(target=drain, daemon=True)
    t.start()

    try:
        if not wait_port(HTTPS_PORT):
            print("\n".join(lines))
            print("Autoloader did not start")
            return 2
        time.sleep(0.6)

        # ---------------- DNS ----------------
        r = parse_response(udp_query("manuals.playstation.net", 1))
        check("DNS A manuals.playstation.net -> 127.0.0.1", r["rcode"] == 0 and r["answers"] == ["127.0.0.1"], str(r))

        r = parse_response(udp_query("manuals.playstation.net", 28))
        check("DNS AAAA manuals.playstation.net -> empty NOERROR", r["rcode"] == 0 and r["an"] == 0, str(r))

        r = parse_response(udp_query("manuals.playstation.net", 65))
        check("DNS HTTPS(type65) manuals.playstation.net -> empty NOERROR", r["rcode"] == 0 and r["an"] == 0, str(r))

        r = parse_response(udp_query("manuals.playstation.com", 1))
        check("DNS A manuals.playstation.com (wildcard match) -> 127.0.0.1", r["rcode"] == 0 and r["answers"] == ["127.0.0.1"], str(r))

        r = parse_response(udp_query("www.playstation.com", 1))
        check("DNS A www.playstation.com -> NXDOMAIN", r["rcode"] == 3, str(r))

        r = parse_response(udp_query("update.sonyentertainmentnetwork.com", 1))
        check("DNS A sonyentertainmentnetwork -> NXDOMAIN", r["rcode"] == 3, str(r))

        r = parse_response(udp_query("example.com", 1))
        check("DNS A example.com (upstream none) -> NXDOMAIN", r["rcode"] == 3, str(r))

        # ---------------- HTTPS ----------------
        ctx = ssl._create_unverified_context()
        status, headers, body = https_get("/document/en/ps5/", ctx)
        check("HTTPS GET /document/en/ps5/ -> 200", status == 200, str(status))
        check("HTTPS index.html served (Loopayeh WebKit Autoloader bundle page)",
              b"LOOPAYEH" in body and b"src/main.js" in body and b"WebKit Autoloader" in body
              and b"AUTOLOADER v1.00" in body,
              body[:120].decode("utf-8", "replace"))
        check("HTTPS no-store header", "no-store" in headers.get("Cache-Control", ""), str(headers))

        status, headers, body = https_get("/document/en/ps5/styles.css", ctx)
        with open(os.path.join(SITE, "styles.css"), "rb") as f:
            css = f.read()
        check("HTTPS styles.css matches bundle", status == 200 and body == css and "text/css" in headers.get("Content-Type", ""), str(status))

        status, headers, body = https_get("/document/en/ps5/src/main.js", ctx)
        check("HTTPS src/main.js 200 + JS MIME", status == 200 and "javascript" in headers.get("Content-Type", ""), str(status))
        check("main.js asks autoloader for autoloader info", b"/__loopayeh_autoloader_info.json" in body)

        expected_installer = f"http://127.0.0.1:{HTTP_PORT}/loopayeh/payloads/loopayeh-installer.elf"
        status, headers, body = https_get("/__loopayeh_autoloader_info.json", ctx)
        check("HTTPS /__loopayeh_autoloader_info.json -> installer_url",
              status == 200 and "json" in headers.get("Content-Type", "") and expected_installer.encode() in body,
              f"{status} {body[:160]!r}")

        status, headers, body = https_get("/document/en/ps5/src/native/boot.fast.js", ctx)
        check("HTTPS boot.fast.js 200", status == 200 and len(body) > 500000, str(len(body)))

        status, headers, body = https_get("/document/en/ps5/elfldr.elf", ctx)
        size_elf = os.path.getsize(os.path.join(SITE, "elfldr.elf"))
        check("HTTPS elfldr.elf 200 + exact size + octet-stream",
              status == 200 and len(body) == size_elf and headers.get("Content-Type") == "application/octet-stream", f"{status} {len(body)}")

        status, headers, body = https_get("/document/en/ps5/project-logo.png", ctx)
        check("HTTPS project-logo.png 200", status == 200 and body[:8] == b"\x89PNG\r\n\x1a\n", str(status))

        status, headers, body = https_get("/document/ja/ps5/src/core.js", ctx)
        check("HTTPS localized /document/ja/ps5/... route works", status == 200 and len(body) > 9000, str(status))

        status, headers, body = https_get("/nope.js", ctx)
        check("HTTPS unknown path -> 404", status == 404, str(status))

        status, headers, body = https_get("/document/en/ps5", ctx)
        check("HTTPS /document/en/ps5 -> 302 trailing slash", status == 302 and headers.get("Location") == "/document/en/ps5/", str(headers))

        # ---------------- HTTP payload ----------------
        status, headers, body = http_get("/loopayeh/payloads/loopayeh-installer.elf")
        size_pm = os.path.getsize(os.path.join(SITE, "loopayeh", "payloads", "loopayeh-installer.elf"))
        check("HTTP installer payload 200 + exact Content-Length + no gzip",
              status == 200 and len(body) == size_pm and headers.get("Content-Length") == str(size_pm) and "Content-Encoding" not in headers,
              f"{status} {len(body)} {headers}")

        status, headers, body = http_get("/")
        check("HTTP / also serves index.html", status == 200 and b"LOOPAYEH" in body, str(status))

        log_text = "\n".join(lines)
        check("Autoloader logged PS5 User's Guide served", "User's Guide opened from" in log_text)
        check("Process still alive", proc.poll() is None, f"exit={proc.poll()}")
    finally:
        # PyInstaller one-file exes run the real app in a child process, so
        # terminate the whole process tree on Windows.
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, text=True)
        else:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    print()
    if failures:
        print("FAILED:", ", ".join(failures))
        print("---- autoloader output ----")
        print("\n".join(lines))
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
