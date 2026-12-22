# Third-party notices

## BariStore

Most of this program's engine is [BariStore](https://github.com/barismd/BariStore)'s
code for a-Shell, from its `ashell` branch at 1.2.4-alpha.6 (2026-12-01), in
Python, under the MIT licence below: `siboot/apple`, `siboot/device` (JIT and
its XPC included), `siboot/pairing` (the pairable host, its ways to
mDNSResponder, the pairing flow), `siboot/sign` (the .p12 reader and writer
included), `crypto.py`, `der.py`, `srp.py`, `http.py`, `log.py`, `state.py`,
`held.py`, `ashell.py`, `launcher.py`, `certs/`, and the tests that came with
it (`tests/` but `test_siboot.py` and `test_install.py`, with
`tests/peers/`); `app.py`, `main.py`, `web.py` and the page's Picture in
Picture follow its `app.py`, `main.py`, `web.py` and `page.html`. siboot
changed it where it differs from a store: its names, `~/Documents/.siboot`,
the certificate's machine name ("siboot"), the anisette server chosen in a
file of its own, HTTP requests that can leave a redirect unfollowed,
lockdownd's values, the iPhone's profiles and AMFI's Developer Mode switch,
capabilities other than Increased Memory Limit, the certificate looked up by
its key, and without BariStore's icons, LiveContainer copies, enterprise
certificate and pairing-tool import. BariStore's own notices
(`THIRD_PARTY_NOTICES.md` on its `ashell` branch) say which projects its code
reads protocols and behaviour from, a-Shell's source among them; siboot adds
none.

Later BariStore code came by way of [siboot X](https://github.com/iamgasgass/sibootX),
a fork of siboot that ports it, under the same licence: from BariStore 1.3.3
(`c0b19f9`), how the pairing service is looked for (`device/session.py`'s
knock, mDNS question and search of the dynamic ports, `device/rppairing.py`'s
handshake check, `pairing/mdns.py`'s PTR targets) with its tests in
`tests/test_device.py`; from BariStore 1.3.4, Wi-Fi on any `en` interface
(`pairing/netinfo.py`) with its tests in `tests/test_pairing.py`. JIT as
StikDebug serves it, with a script for each app (siboot X 2.3.0–2.9.0, from
BariStore 1.3.3 and iLoader X 1.6): `device/jit.py` whole (its `choose`,
`has_txm`, serving, relaunches and LiveContainer's windows), `awake.py`,
`device/services.py`'s heartbeat and AFC folder listing, the JIT requests read
from an app's code (`sign/codesign.py`'s `jit_requests`, `sign/bundle.py`'s
`jit_requests`), `state.py`'s settings, and `siboot openjit`; JIT for an app
inside LiveContainer (siboot X 2.9.0): `lcapps.py` and `siboot openjit lc`;
with their tests in `tests/test_device.py` and `tests/test_siboot.py`.
StikDebug's scripts (AGPL) are not copied: their behaviour is written again,
as BariStore and iLoader X write it.

The full-screen page (`siboot/bridge.py`, added in this Chinese fork's
2.4.0-zh.2) is adapted from BariStore 1.5.0/1.5.1's `baristore/bridge.py`
on its `main` branch, under the same MIT licence below (Copyright (c) 2026
BariStore contributors): presenting the page in a web view of the program's
own over a-Shell's root view controller, hiding a-Shell's navigator bar in
the fallback, putting a-Shell back as the program quits, and handing the
view to the next build at an update. BariStore's link catching, Home Screen
icon, background task and iPad window handling are not taken.

```
MIT License

Copyright (c) 2026 BariStore contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

siboot's own parts (`siboot/app.py`, `catalog.py`, `install.py`,
`handoff.py`, `sources.py`, `update.py`, `command.py`, `main.py`, `web.py`,
`web.html`, `build.py`, `install.sh`, `tests/test_siboot.py`,
`tests/test_install.py`) are siboot's rootshell build ([`../rootshell`](../rootshell))
written again in Python for a-Shell, MIT as siboot's are.

## SideInstaller

siboot is [SideInstaller by FrizzleM](https://github.com/FrizzleM/SideInstaller)
from a terminal, and takes from it what the rootshell build does
([`../rootshell/THIRD_PARTY_NOTICES.md`](../rootshell/THIRD_PARTY_NOTICES.md),
with SideInstaller's licence): its art (`siboot/assets/`), its design (the
page), and how it installs, signs and sets up each app and what it hands each
one (`catalog.py`, `install.py`, `handoff.py`, `app.py`), and its Import
pairing file: the two kinds of record, the lockdown route through lockdownd's
heartbeat and CoreDeviceProxy, and the personalized disk image below iOS 26.4
(`pairing/imported.py`, `device/lockdown.py`, `device/jit.py`). siboot downloads
SideInstaller's own releases from its GitHub releases when it installs them;
it doesn't redistribute them.

## What it runs on

a-Shell's own Python (3.13) and its standard library, and `cryptography`
(Apache-2.0 OR BSD-3-Clause), which a-Shell ships (3.4.8): nothing is
installed with pip, and no library is carried here. TLS to the web is
Python's `ssl`; the tunnel's TLS-PSK is BariStore's own.

Test-only (not in the program): `tests/peers/smolpeer` uses `smoltcp` (0BSD) as
a TCP peer; `tests/peers/oracle` builds the rootshell build's SRP, SipHash and
OPACK code with `num-bigint`, `sha2`, `rand` and `plist` (MIT OR Apache-2.0).
OpenSSL checks the TLS-PSK client, the PKCS#12 files, the CSR and the
signatures.

## Apple certificates (`siboot/certs/`)

Apple Root CA, Apple Root CA - G3 and the Apple Worldwide Developer Relations
intermediates G2–G6: Apple's public CA certificates, to complete code-signing
chains and to trust Apple's servers.
