# Loopayeh WebKit Autoloader

**Loopayeh WebKit Autoloader** is a single-file Windows program (`loopayeh-webkit-autoloader.exe`) that
serves the **ElNino** PS5 WebKit jailbreak chain to the console through
**Settings → User's Guide**. Everything is local and offline: the bundle is
embedded in the exe, no internet, Node.js or Python install is needed.

- **Supported PS5 firmware:** 14.00, 14.10, 14.20, 14.22, 14.23, 14.40, 14.42 (14.00 and above)
- **How it works:** DNS spoofs `manuals.playstation.net` → PC IP, HTTPS (443)
  serves the bundled page, HTTP (80) serves the installer ELF to the PS5's `elfldr`.

## Credits

### ElNino exploit chain — all exploit credit to its creators

The jailbreak chain embedded in this autoloader is **ElNino**, created by
**BreadJS**, **Ascend** and **GK1899** (GPL-3.0):

- https://github.com/BreadJS/elnino
- https://github.com/BreadJS/elnino/

Thanks to the ElNino contributors and PR authors:

- **SSN (Jaden Miller)** — gave userland R/W
- **TFujiwara** — gave NaN subscription for GLM 5.3
- **discodrew** — for using Claude subscription
- **UnknownLabs community** — thanks for the ride and the fun calls
- **n13ldo** — small fixes for 14.00 support
- **siddhi ^^** — 14.40 and 14.42 support

Other credit:

- **PS5 WebKit Autoloader** by **itsPLK** — the PC autoloader / User's Guide idea:
  https://github.com/itsPLK/ps5-webkit-autoloader
- **Loopayeh WebKit Autoloader** name, page skin, icons, console UI, PC autoloader and packaging — **Loopayeh**

## Ready-to-use files (`release/`)

| File | What it is |
| --- | --- |
| `release/loopayeh-webkit-autoloader_v1.00.exe` | Windows autoloader — just run it |
| `release/loopayeh-webkit-autoloader_v1.00.py` | Python source of the autoloader (same as `loopayeh_webkit_autoloader.py`) |
| `release/loopayeh-webkit-autoloader_v1.00.elf` | Installer ELF for installing the Loopayeh Autoloader on a jailbroken PS5 (send with elfldr / Payload Manager) |

The same files are attached to the GitHub release.

## Quick start

1. Close any other PS5 autoloader using ports 53 / 443 / 80.
2. Run **`loopayeh-webkit-autoloader_v1.00.exe`**. If Windows Firewall asks, click **Allow access**.
3. The window shows the PC's LAN IP, e.g.:

   ```
   PC LAN IP   : 192.168.100.3
   ```

4. On the PS5: **Settings → Network → Set Up Internet Connection** → your
   connection → **Advanced Settings → DNS Settings → Manual**

   - **Primary DNS:** the PC IP shown in the window
   - **Secondary DNS:** `0.0.0.0`

5. On the PS5 open **Settings → User's Guide**. The browser opens the
   Loopayeh page and the chain starts by itself; watch the **Logs** panel on
   the PS5 screen. If the page does not load, reopen User's Guide; if a
   certificate warning appears, accept it.
6. When the chain completes, the Loopayeh installer loads and installs the
   **Loopayeh Autoloader** homescreen app. After that, set DNS back to
   **Automatic** and **reboot the PS5**.
7. Launch **Loopayeh Autoloader** from the PS5 homescreen — it runs fully
   offline from the cache.

## Console UI

- Fits one screen at startup (clears the terminal first).
- Compact header with the Loopayeh icon stays pinned on top while the page is
  running; live logs are shown in the `LIVE LOG` box.
- Colour themes: `--theme cyan|violet|green|amber|pink` (default `cyan`, or env
  `LOOPAYEH_THEME`), `--no-color`, `--no-animation`.

## Command line options

```
loopayeh-webkit-autoloader.exe [--ip IP] [--bind 0.0.0.0]
                               [--dns-port 53] [--https-port 443] [--http-port 80]
                               [--upstream auto|IP[,IP]|none] [--payload local|github]
                               [--no-dns] [--no-https] [--no-http] [--cert PATH]
                               [--theme cyan|violet|green|amber|pink] [--no-color]
                               [--no-animation] [--add-firewall] [--version] [--help]
```

- `--ip 192.168.x.y` — pick the PC IP to advertise when there are several adapters.
- `--theme ...` — console accent colour.
- `--add-firewall` — (Administrator) add Windows Firewall rules for UDP 53, TCP 80, TCP 443.
- `--no-dns --no-https --http-port 8123` — local HTTP preview in a PC browser.

Windows Internet Connection Sharing (ICS) permanently holds UDP 53 while it is
running; Loopayeh WebKit Autoloader detects that and shares UDP 53 automatically.

## Repository layout

```
loopayeh_webkit_autoloader.py  autoloader source (Python 3 standard library only)
sitebundle.py                  packs site/ into the encrypted sitebundle.bin
site/                          source files: page, chain scripts, installer ELF, elfldr, cert
site/loopayeh/payloads/loopayeh-installer.elf
assets/loopayeh.ico            application icon (black square, white Loopayeh "L")
assets/version_info.txt        Windows version info
tests/test_sitebundle.py       stdlib unit tests for the site bundle + build script
tools/smoke_test.py            end-to-end self-test (DNS + HTTPS + HTTP + autoloader info + payload)
build.ps1                      rebuilds the exe with PyInstaller
release/                       prebuilt exe, py source and ELF payloads
LICENSE                        GPL-3.0
```

## Build from source

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -Name loopayeh-webkit-autoloader
python -m unittest discover -s tests
python tools\smoke_test.py dist\loopayeh-webkit-autoloader.exe
```

Requirements: Python 3.10+, PyInstaller (tested with 6.22.3).

`build.ps1` first runs `sitebundle.py`, which packs every file under `site/`
into the encrypted `sitebundle.bin` (zlib compressed, SHA-256 counter-mode XOR
stream, truncated SHA-256 integrity tag, key material split across three
parts). Only `sitebundle.bin` is embedded in the exe (`--add-data
"$root\sitebundle.bin;."`) and PyInstaller is run with `--optimize 2`; the
loose `site/` folder is never bundled.

## Semi-closed source

The source repository is private; only built release artifacts are published
publicly. The shipped exe does **not** contain the readable `site/` folder:
the page, chain scripts, installer ELF, elfldr and certificate are embedded as
the encrypted `sitebundle.bin`, decrypted into memory at startup and served
from there. Python bytecode is compiled with `--optimize 2` (docstrings
dropped). Running from source is unchanged: if `sitebundle.bin` is absent or
damaged, the autoloader falls back to the loose `site/` folder for
development.

Honest limits: this is practical obfuscation, not DRM. The decryption key
ships inside the exe, so a determined reverse engineer can recover the bundle
contents from the process memory or the executable; the Python code itself is
still recoverable from a PyInstaller build. Note: `release/loopayeh-webkit-autoloader_v1.00.py`
is an older public copy of the plain Python source; remove it from the
published release if the source should stay private.

## License

GPL-3.0 — see `LICENSE`. The ElNino chain files under `site/` are GPL-3.0 by
BreadJS, Ascend & GK1899; all exploit credit goes to them.
