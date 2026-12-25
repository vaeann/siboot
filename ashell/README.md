# siboot for a-Shell

> **简体中文 Fork 说明：**本仓库是 [FrizzleM/siboot](https://github.com/FrizzleM/siboot)
> 的非官方简体中文版，显示名 **siboot V**（V 取自 vaeann，由 vaeann 维护，
> 以区别于原版 siboot 与 siboot X；仓库名不变，启动命令为 `sibootv`），界面、安装流程
> 和终端提示已汉化，安装与更新从
> [vaeann/siboot](https://github.com/vaeann/siboot) 下载。下方是上游英文技术文档，
> 其中 siboot 指原作、安装命令已换成本仓库；中文使用说明见[仓库首页](../README.md)。

SideInstaller, from a terminal. siboot installs SideInstaller, SideStore,
LiveContainer + SideStore, Madeira, AltStore or any IPA onto the iPhone it
runs on, signed with your own Apple Account, from
[a-Shell](https://apps.apple.com/app/id1473805438) or
[a-Shell mini](https://apps.apple.com/app/id1543537943) (free, App Store): no
computer, no certificate, no other app to pair with. It also has SideInstaller's
tools, in SideInstaller's design: sideloaded apps and their refresh,
certificates, pairing, JIT, entitlements and sources.

It's a Python program that a-Shell's own Python runs, on
[BariStore](https://github.com/barismd/BariStore)'s engine for a-Shell
([below](#how-it-runs-in-a-shell)), and it shows its app as a page in a-Shell's
own browser. The rootshell build ([`../rootshell`](../rootshell)) stopped
working when rootshell 1.0.17 took WebAssembly out, and Apple removed Open
Minis ([`../minis`](../minis)) from the App Store; both are kept, discontinued.

## Running it

Needs iOS 27 or later (iOS 17 to 26 with a pairing file made on a computer,
[below](#below-ios-27-a-pairing-file-from-a-computer)), Wi-Fi, and, from the App Store, a-Shell (or a-Shell
mini, much smaller) and [WireGuard](https://apps.apple.com/app/id1441195209)
for siboot's [Loopback](#loopback-wireguard). With a pairing file that holds a
lockdown record, which a computer makes, siboot connects
[with no VPN](#with-no-vpn-a-pairing-file-with-a-lockdown-record), over Wi-Fi or
Personal Hotspot, and WireGuard isn't needed. Before the first run:

1. **Developer Mode: On** (Settings › Privacy & Security › Developer Mode, then
   Restart). Not listed? It shows once siboot is waiting to pair, so turn it on
   then; the iPhone restarts, and the next run keeps the pairing.
2. **Loopback:** on Wi-Fi, turn it on in WireGuard. siboot shows how when
   it's off (Settings › iPhone › **Set up Loopback** too). LocalDevVPN, taken
   down from the App Store, still works where it's installed. Not needed with a
   lockdown pairing file.
3. **Local Network:** tap **Allow** when a-Shell asks. siboot asks before the
   first pairing, or the first connection with an imported file; turned down,
   it's under Settings › Privacy & Security › Local Network › a-Shell.

Then paste this line into a-Shell and press Return:

```sh
curl -fsSL https://raw.githubusercontent.com/vaeann/siboot/main/ashell/install.sh | sh
```

It installs siboot and opens it; later, type `sibootv`. The first time, the
terminal shows the same list (press Return if it waits). siboot opens its page
in a-Shell's browser ([below](#the-app)). Pick the app on the Install tab and
tap **Install**.

The first install pairs this iPhone with siboot: tap **Start pairing**, and a
Picture in Picture appears: it keeps a-Shell running while you're in Settings,
and shows the code. Open Settings › Privacy & Security › Developer Mode, scroll
to the bottom, tap **Pair with siboot**, and enter your passcode, then the
6-digit code. Go back to a-Shell once Settings says it's paired; siboot keeps
the pairing and doesn't ask again. Below iOS 27 there's no "Pair with siboot":
import a pairing file instead ([below](#below-ios-27-a-pairing-file-from-a-computer)).
Then your Apple Account email, password and
verification code, and, if the account is on more than one developer team,
which team signs. siboot keeps the sign-in Apple gives back, never the
password, and asks again only once that runs out. After the first install,
trust your Apple Account in Settings › General › VPN & Device Management. A
free account's apps last 7 days (My apps refreshes them); a paid team's last a
year.

Keep a-Shell in front while siboot works: iOS stops a-Shell in the background,
unless a Picture in Picture keeps it running (pairing, and SideStore's
certificate). A task iOS cut short says so: run it again with a-Shell in front.

[`install.sh`](install.sh) downloads [`bin/siboot.zip`](bin) from this
repository (from jsDelivr where raw.githubusercontent.com is blocked), checks
it against the SHA-256 the script carries before anything in it runs, keeps it
in Documents/.siboot/app, puts the `sibootv` command in Documents/bin, where
a-Shell finds commands, and starts it. The command runs the zip, which Python
imports from as it is. Started from the install line, siboot gets no terminal
input (the line is a pipe): quit it from Settings › Quit siboot or with
Ctrl-C.

| Command | |
|---|---|
| `sibootv` | Opens siboot. Typed in another a-Shell window while siboot runs, it opens that one's page. |
| `sibootv refresh` | Refreshes every app siboot installed (`sibootv refresh <bundle ID>`: one of them) and answers in one line. With siboot running, that one refreshes; otherwise it refreshes in this window, without the page. For a Shortcut: [below](#refreshing-from-shortcuts). |
| `sibootv openjit <bundle ID> [script]` | Opens an app with JIT ([below](#jit)), as Tools › JIT does: through siboot when it runs, else here, serving the app until it lets go or quits. The bundle ID as **My apps** shows it, or as published. |
| `sibootv openjit lc <identifier> [script]` | Opens an app inside LiveContainer with JIT, by the identifier Tools › JIT › **In LiveContainer** shows. |
| `sibootv update` | Puts the published build in place of this one (also: About › Check for updates, which starts siboot again into it; or the install line again). |
| `sibootv log` | Prints siboot's log, to share when something goes wrong. |
| `siboot --version` | Its version. |

siboot runs in its a-Shell window until it's quit: Settings › **Quit siboot**,
`quit` typed in that window, or Ctrl-C. `refresh` typed there refreshes your
apps, as **My apps** does.

### Refreshing from Shortcuts

A free Apple Account's apps last 7 days. `siboot refresh` renews every app
siboot installed, keeping its data, so a Shortcut can do it. In the Shortcuts
app:

1. **Set VPN**: Connect, Loopback (WireGuard's tunnel).
2. **Wait**: 3 seconds.
3. **Execute Command** (a-Shell): `siboot refresh`; under Show More, **Open the
   app to execute the commands?**: **Yes** (in the background, a-Shell's
   commands get no network).

With a pairing file that [needs no VPN](#with-no-vpn-a-pairing-file-with-a-lockdown-record),
leave out the first two.

a-Shell comes to the front and siboot answers in one line, "Refreshed
SideStore, LiveContainer.", or why not: keep a-Shell in front until then. A
refresh needs what an install needs (Wi-Fi, Loopback, the pairing; Mobile
Data Mode needs the page, so on mobile data alone it says to join Wi-Fi). Most
apps get a new profile in seconds, once siboot has checked that it can stand in
for the one the app runs under: the same App ID, siboot's certificate, this
iPhone and every entitlement. Any other app is signed and installed again. What
only you can answer (a sign-in Apple asks for again, which team signs) stops
it, and it says so: open siboot and refresh from **My apps**. With siboot
running already, that one refreshes, and its page shows it.

To have it run by itself, make that Shortcut, then Shortcuts › Automation ›
New Automation: **Time of Day**, Daily (or **When Charger Is Connected**),
**Run Immediately**, then **Run Shortcut** with it. Once a day keeps 7-day apps
going.

### JIT

Tools › JIT starts an app under the debugger, from siboot X 2.3.0–2.9.0
(BariStore 1.3.3, iLoader X 1.6), and answers it as
[StikDebug](https://github.com/StephenDev0/StikDebug) does
([`siboot/device/jit.py`](siboot/device/jit.py)). On an iPhone without TXM
(most before iOS 26) attaching is all JIT takes: the app is let go at once. With
TXM, the app asks the debugger for executable memory while it runs, so siboot
keeps answering it, on a tunnel of its own, through the app's relaunches, with
a-Shell kept awake by silent audio while it does. Each app gets a script,
picked under its name: **Universal** (StikDebug's universal.js, `brk #0xf00d`:
apps made for iOS 26 and LiveContainer), **Legacy** (legacy.js, `brk #0x69`:
UTM and older emulators), **Geode** or **maciOS**. **Auto** goes by
StikDebug's lists of apps, then by the requests found in the app's own code
(read once from the IPA siboot signed it from), then Universal. The pick is
kept; `siboot openjit APP script` overrides it once.

JIT needs the developer disk image. From iOS 26.4 that's the cryptex. On iOS
17 to 26.3 it's Xcode's personalized image (17 MB, from
doronz88/DeveloperDiskImage through jsDelivr), which the image mounter takes
with a ticket Apple's TSS signs for this iPhone's nonce, as idevice and
pymobiledevice3 mount it. siboot shows how much of it has arrived, and
**Cancel** stops it. On iOS 17 to 26, siboot reaches the iPhone with an
imported pairing file ([below](#below-ios-27-a-pairing-file-from-a-computer)).

**In LiveContainer** lists the apps inside LiveContainer (not its hidden or
locked ones, nor those it shares with LiveContainer2 and 3) and opens one with
JIT at once: LiveContainer starts under the debugger with the app as its
selected one, as LiveContainer's own JIT launch does, so no LiveContainer
screen comes in between. An app LiveContainer never ran gets its data
container first. For a Shortcut on the Home Screen: **Execute Command**
(a-Shell) with `siboot openjit lc` and the identifier shown there.

From eight apps on, either list can be searched, by name or bundle ID.

## The app

SideInstaller's tabs, drawn as SideInstaller draws them (its colours, its art,
its words), with the gear for Settings at the top. The same page as the
rootshell build's ([`../rootshell/README.md`](../rootshell#the-app) has every
tab), with what a-Shell needs:

- a-Shell's browser opens no other app, so **Open**, LiveContainer's
  certificate link and the links in About go through siboot, which hands them
  to iOS (a-Shell's `openurl`).
- It has no share sheet: an exported pairing file or certificate is saved in
  the Files app, On My iPhone › a-Shell › siboot. **Copy** in Settings › Log
  uses a-Shell's clipboard.
- **Pairing** and **Use SideStore's certificate** start a Picture in Picture
  from your tap, which keeps a-Shell running behind Settings (or SideStore and
  Safari) and shows the code or what to do next. If iOS closes it, the pairing
  popup offers it again.
- SideStore answers its certificate request by opening siboot's address in
  Safari: the page there says to go back to a-Shell, where siboot asks before
  it signs with that certificate. SideStore builds on AltSign write it with
  the empty password, whatever password they send (SideInstaller #130): siboot
  tries the one sent, then the empty one, then this Apple Account's
  certificate IDs, and reads the archives OpenSSL 1.x and LibreSSL write
  (Triple DES and RC2, which a-Shell's `cryptography` lacks).
- Back from the background, the page says **Reconnecting…** while siboot makes
  its listener again; after an update it reloads by itself.
- What a page reads by itself as it opens (the certificates, the apps on the
  iPhone) asks for nothing, and when it fails only the log says so: its button
  is there to load it.

Each app is signed as SideInstaller signs it, and handed what SideInstaller
hands it ([`siboot/install.py`](siboot/install.py),
[`siboot/handoff.py`](siboot/handoff.py)), as in the rootshell build. A custom
IPA, once installed, is kept under its own name, so a later refresh that signs
it again still has it. Signing leaves out an IPA's Apple Watch app, which
still names the app's old identifier, as installd checks (IPAs with one
installed only once it was deleted by hand), and what macOS added to it,
`__MACOSX/` and `._` (AppleDouble) files: Nightflix's newest IPA has one beside
its app, and the install failed on it.

An app made for a newer iOS than this iPhone's stops before anything is asked
or signed, and says which iOS it needs. When iOS refuses a fourth app (it
allows three signed with a free Apple Account), siboot says what counts,
expired apps too, and where to find one to delete. **Cancel** stops a download
at once, and an install that stops leaves no signed copy behind. A finished one
shows only what's left for you to do, such as trusting your Apple Account the
first time; with nothing left, only the button that opens the app.

### One certificate on two devices

Tools › Certificates › **Import certificate** takes the .p12 that SideInstaller
or siboot exported on another iPhone or iPad (**Export**), with its password if
it has one, and siboot signs with it from then on. Both devices then share one
certificate, so on a free Apple Account neither has to revoke the other's, which
would stop the apps signed with it. siboot asks Apple first whether the
certificate is one of this Apple Account's; when it isn't, or was revoked,
nothing changes.

### Sources

Tools › Sources lists the apps of AltStore-format sources: SideInstaller's own,
SideStore's, AltStore's and LiveContainer's, which it suggests, and any other
you add by its link. An app offers the newest version this iPhone's iOS runs,
going by the oldest and newest iOS its source gives, from each source and beta
track. The others are its version history, and those this iPhone can't run are
greyed out with the iOS they take. A source that can't be fetched says why,
keeps the apps it had, and is fetched again the next time Sources opens
([`siboot/sources.py`](siboot/sources.py)).

### Colors

Settings › **Colors** has a main and a secondary color, each from eight
presets, a hex code or the color picker, as SideInstaller 2.7.0 has them. The
main one goes to buttons, icons, the glow at the top of each page, siboot's own
pictures and the Picture in Picture; the secondary one tints cards, popups and
quiet buttons, always as dark as siboot's own. The black behind them stays. A
main color too dark or too light to read is changed only where it has to be.

### How the page is kept to this iPhone, and to itself

([`siboot/web.py`](siboot/web.py))

- Every path starts with 128 random bits, kept from run to run so a page left
  open finds siboot again. Any app on the iPhone, and any website open in
  Safari, can reach a loopback port, but none can guess them.
- The listener is on 127.0.0.1 alone, and the Host header must name the
  loopback and the port: no DNS rebinding.
- What's tapped is POSTed as JSON, from the page's own origin when the browser
  names one, so a form on another site can't send it. The one link others open
  is the one SideStore opens with its certificate: it only starts a check, and
  nothing changes until you say yes.
- The page loads no script from anywhere else, can't be framed, and sends no
  referrer: its address carries the key. Pictures may come from the sources'
  own https addresses (their apps' icons and screenshots).
- Everything it shows from siboot is set as text, never as markup.
- An answer goes to the question that asked for it and no further: the password
  is never sent back to the page, and the log never holds an email, a password,
  a code or the page's key.

## How it runs in a-Shell

a-Shell runs WebAssembly (`wasm`, `wasm3`, `wasmkit`) with no sockets, so the
rootshell build's `siboot.wasm` can't run there; of a-Shell's runtimes only
Python and Node have BSD sockets. So this is siboot in Python, on BariStore's
engine for a-Shell, which BariStore ported from the same Rust core siboot's
rootshell build runs on ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md),
MIT): HTTP (`http.py`), the pairing host and its announcement
(`siboot/pairing`), the tunnel, TCP stack and device services, JIT included
(`siboot/device`), Apple sign-in and the developer portal (`siboot/apple`),
and code signing (`siboot/sign`). siboot's own are the rootshell build's Rust
written again in Python: the app (`app.py`: its state, the install's steps,
the tools), what SideInstaller does for each app (`catalog.py` downloads,
`install.py` signs, `handoff.py` hands over), sources (`sources.py`), the page
(`web.py`, `web.html`, SideInstaller's art in `siboot/assets`), the update
(`update.py`) and the commands (`main.py`, `command.py`). It needs nothing but
Python's standard library and `cryptography`, both of which a-Shell ships
(`cryptography` 3.4.8, built without Rust: only what that version has is
used).

What siboot relies on in a-Shell, as BariStore found it (in a-Shell's source,
and on its owner's iPhone):

- `sh` without `-c` is dash, so the piped install line runs; it has no `exit`
  or `cd` (they'd act on the window) and no `python3 -c`. `$HOME` can't be
  written; Documents can. A file in Documents/bin that starts with
  `#!/usr/bin/env python3` is a command.
- Python runs a-Shell's commands through `subprocess`: `internalbrowser` (the
  window's own browser, where the page lives), `openurl`, `pbcopy`, `ifconfig`.
- a-Shell runs in the background only while it plays media: a Picture in
  Picture of a canvas, requested on the paused video before it plays, inside
  the tap (a-Shell's browser would play it full screen otherwise).
- iOS takes a suspended app's sockets: siboot asks its own address every 3 s
  and makes the listener again when it stops answering. Pairing makes its
  sockets again after a suspension, and when they stop working.
- a-Shell mini is built from the same Swift: `TERM_PROGRAM=a-Shell`, the
  same commands and browser, and Python with `cryptography` (it lacks only
  Pillow, which siboot doesn't use). siboot names the app as the iPhone does
  (`APPNAME`, `ashell.app_name()`), in Files, Local Network and its texts.
- Pasted anywhere but a-Shell or a-Shell mini, the install line installs
  nothing and says where siboot runs; so does rootshell's old line.
- `shutil.rmtree` hung the whole program in a-Shell: siboot deletes files one
  by one.

### Pairing in a-Shell

iOS 27 lists a host under Settings › Privacy & Security › Developer Mode ›
"Pair with …" when it advertises `_remotepairing-pairable-host._tcp`, and then
dials it to pair. a-Shell has no multicast entitlement and declares no Bonjour
services, so the rootshell build's multicast announcement is refused. What gets
through, as BariStore found on an iPhone 14 with iOS 27.2.1: the same
announcement sent as unicast datagrams to port 5353 of this iPhone's own Wi-Fi
address, of the Wi-Fi subnet's broadcast address and of its IPv6 addresses.
mDNSResponder takes them while it has a question open, which Settings'
Developer Mode page has, so siboot sends them every second while it waits,
with a new host identity for each pairing, and withdraws them afterwards. The
code is made when Settings asks for it and shown on the page and in the
Picture in Picture (a-Shell can't post a notification); a mistyped code means
a new one at the next try, five tries in all. On a Wi-Fi that runs IPv6 alone,
siboot announces the IPv6 address it was given, and listens there too.

Closing the Picture in Picture lets iOS stop a-Shell, and Settings then has
nothing to show: "Pair with siboot" doesn't appear, or a tap on it goes
nowhere. Back in a-Shell, siboot announces itself again from new sockets (iOS
takes a stopped app's), and the pairing popup says how long a-Shell was
stopped, with the Picture in Picture's button. It also lists what to check when
the entry doesn't show: Developer Mode's page opened again, Wi-Fi, a-Shell's
Local Network access, and a restart.

### Below iOS 27: a pairing file from a computer

Below iOS 27, Settings has no "Pair with …", so siboot can't pair with the
iPhone it runs on. It connects with a pairing file made on a computer instead,
as SideInstaller's **Import pairing file** does
([`siboot/pairing/imported.py`](siboot/pairing/imported.py)): the **Import a
pairing file** card on the Install tab, or Tools › Pairing, picks it in Files.
A file holds one record or both:

- **Lockdown** (`HostCertificate`, `HostID`, `SystemBUID` and the rest):
  iLoader's file (**Manage Pairing File › Export**), idevice_pair's
  "Lockdown", jitterbugpair, pymobiledevice3, or the file StikDebug and
  SideStore use. It's the only kind that needs
  [no VPN](#with-no-vpn-a-pairing-file-with-a-lockdown-record).
- **RemotePairing** (`public_key`, `private_key`, `identifier`): idevice_pair's
  "Remote pairing", or iLoader's file, which holds both. It works through
  Loopback from iOS 17.4, and it's the only kind that works there from iOS
  26.4: lockdownd hangs up on Loopback at the first request.

Through Loopback, a file with both records tries lockdown first below iOS
26.4, and RemotePairing first from then on; if the first fails, siboot tries
the other. siboot gets this iPhone's iOS version from its Darwin kernel
(`os.uname()`).
Apps that take the pairing file get the imported one. SideStore gets each
record as a file of its own, with the protocol this iOS takes. SideInstaller
gets the file and its name. The iPhone refuses a file made for another iPhone,
or one made before it was erased or its trusted computers were reset; siboot
then says to make a new one. Pairing on iOS 27 replaces an imported file, and
**Forget** removes it.

### With no VPN: a pairing file with a lockdown record

SideInstaller 2.7.0's direct route. How siboot connects depends on the pairing:

| Pairing | siboot connects |
|---|---|
| The iPhone paired with itself (iOS 27), or a file with a RemotePairing record alone | through [Loopback](#loopback-wireguard), on Wi-Fi |
| A file with a lockdown record, on any iOS siboot runs on | by itself, over Wi-Fi or Personal Hotspot; Loopback is the backup, where it takes the file |

With a lockdown record siboot connects to lockdownd (port 62078) at this
iPhone's own address on Wi-Fi, or on Personal Hotspot (`bridge100`,
172.20.10.1: there as soon as the hotspot is on, with nobody joined). iOS
refuses an app a plain connection there. An IPv6 socket that carries IPv4,
bound to `lo0`, gets through, and lockdownd sees an address on one of the
iPhone's own networks, which is what it asks for since iOS 26.4. Then come a
lockdown session in TLS with the file's host certificate, lockdownd's heartbeat
(answered as long as a tunnel is open; tunnels share one, since iOS keeps a
single one for each pairing), and CoreDeviceProxy, which speaks the same
CDTunnel as the RemotePairing route
([`siboot/device/lockdown.py`](siboot/device/lockdown.py)). That these socket
calls work is [zhosix/ldprobe](https://github.com/zhosix/ldprobe)'s finding;
siboot writes them itself, with none of its code.

It opens at once or not at all, so siboot gives it 10 seconds. When it doesn't
open on one network, siboot tries the other if it's on, then Loopback if that's
on, else **Couldn't connect to this iPhone** asks for one of them and carries
on by itself once it's there. Where it failed before, Loopback goes first the
next time while it's on. On mobile data alone, **Join Wi-Fi** says to turn on
Wi-Fi or Personal Hotspot. a-Shell needs its Local Network access for this, as
for pairing: iOS counts the iPhone's own address on Wi-Fi as the local network,
and blocks it without a word.

SideInstaller measured it on an iPhone 16 with iOS 27.3.1 over Wi-Fi: the
tunnel up in 0.11 seconds and alive 37 seconds later. Over Personal Hotspot
and below iOS 27 nobody has tried it (ldprobe's issue 1 reports the hotspot
refused on iOS 27.2), and siboot's hasn't run in a-Shell on an iPhone yet.

### Signing in to Apple

A sign-in has to come from what Apple takes for a Mac or a PC. siboot gets that
identity from an anisette server, which never sees your Apple Account or its
password. **Auto** (Settings › Anisette server) starts with the server that
worked last, then goes through those listed there, iLoader's first, until one
works; one you pick yourself is the only one used.

Since 25 December 2026 Apple answers a sign-in that doesn't say which app it
comes from with error -20970, "Your account information was entered
incorrectly", without looking at the account. siboot says it's siboot.

Since about 20 December 2026 Apple refuses many new identities before it looks
at the account (error -29004, "possible environment mismatch"), eleven in twelve
on 25 December, and never takes one it has refused. siboot then makes another
and tries again, up to 20 on each of two servers. That takes about 40 seconds on
average, two and a half minutes at most, and the one Apple takes is kept for the
next sign-ins. Apple asks for a verification code again after that, as for any
new Mac. The identity your saved sign-in belongs to stays until another has
signed in. If all are refused, siboot says that it isn't about your Apple
Account, and what to try.

When Apple can't be reached, siboot says which it is, and why the connection
failed: this iPhone has no internet, something blocks gsa.apple.com (a
firewall, a DNS filter, another VPN app), or no anisette server works. It asks
for no password then. A connection lost while signing says so too
([`siboot/apple/gsa.py`](siboot/apple/gsa.py)).

### Loopback: WireGuard

For an iPhone that paired with itself, and the backup for the rest: siboot
reaches the iPhone it runs on through a VPN that hands every connection
for 10.7.0.1 back to the iPhone, source and destination swapped: its pairing
service, its device tunnel and lockdownd take them as they take a computer's.
LocalDevVPN did that until it was taken down from the App Store (December
2026), and sing-box MT is going too, so it's WireGuard now. WireGuard can't hand
packets back by itself, so siboot answers it: while siboot runs, it's the
WireGuard server at 127.0.0.1:51820
([`siboot/device/wireguard.py`](siboot/device/wireguard.py)), and sends each
IPv4 packet for 10.7.0.1 back with the addresses swapped, as SideStore's
em_proxy does, with em_proxy's keys (SideStore's own WireGuard tunnel,
SideStore.conf, works too). **Save Loopback.conf** puts the tunnel in Files
(On My iPhone › a-Shell › siboot); in WireGuard, tap +, then Create from file
or archive, and pick it. [sideinstaller.net/loopback](https://sideinstaller.net/loopback)
has the same file. It works only while siboot runs, and WireGuard stops in
Airplane Mode. While another app holds the port (SideStore or SideInstaller,
in the background), siboot can't answer, and says to close that app.

siboot checks Loopback by connecting to 10.7.0.1 at a port it listens on
itself: the connection reaches it only through the loopback. When it's off,
Install and what you start show **Turn on Loopback**, and carry on by
themselves once it answers.

### Mobile Data Mode (beta)

Only for a tunnel through Loopback: with a pairing file that
[needs no VPN](#with-no-vpn-a-pairing-file-with-a-lockdown-record), turn on
Personal Hotspot instead.

SideInstaller 2.3.0's Mobile Data Mode, the same way. On mobile data without
Wi-Fi, iOS refuses every new connection the loopback carries to the iPhone's
pairing service, on every port; in Airplane Mode it takes them, and a tunnel
opened then keeps working once mobile data is back (SideInstaller's notes:
iPhone 16, iOS 27.2.1). a-Shell's `ifconfig` tells Wi-Fi (an `en` interface
with an IPv4 address that isn't link-local: usually `en0`, but one iPhone14,5
had it on `en2`) from mobile data (a `pdp_ip` interface that is up with an
IPv4 address or a global IPv6 one).

So when what you start (an install, a refresh, a tool) needs a new tunnel on
mobile data alone, siboot asks whether to try Mobile Data Mode or use Wi-Fi,
the stable way. Tried, a popup walks you through Control Center to turn
Airplane Mode on (it carries on by itself once mobile data is gone and
Loopback still answers, and says so when it dropped), siboot opens
the tunnel, and another popup has Airplane Mode turned off before the sign-in,
the download, Apple's signing or JIT's disk image. Every device service goes
through that one tunnel on siboot's own TCP stack, and siboot keeps it while it
answers, as it does on Wi-Fi; JIT asks RSD for debugserver through it once the
disk image is on, instead of opening another. A task that ends in Airplane
Mode says it can go off. A refused dial on mobile data searches no other
port.

It needs a loopback that keeps running in Airplane Mode: LocalDevVPN, where
it's still installed. WireGuard stops there, so through WireGuard it isn't
offered: on mobile data alone, siboot says to join Wi-Fi.

What it doesn't cover: pairing (siboot shows itself to Settings at the Wi-Fi
address, so pairing needs Wi-Fi once), a tool's list read as its page opens
(skipped on mobile data alone until you tap), and `siboot refresh` with no
siboot running (no page to answer on). Every step is logged under "Mobile Data
Mode:". Like SideInstaller's, it hasn't been tried feature by feature on an
iPhone yet: whether a kept tunnel lasts through a sign-in with a code, and
whether `pdp_ip`'s IPv6 addresses linger in Airplane Mode, are unknowns.

### Where GitHub is blocked

Where GitHub is blocked (mainland China, Iran), it's reached only through
another VPN, and iOS runs one VPN at a time. With a pairing file that needs no
VPN there's nothing to switch: yours stays on. Any other needs Loopback from
the first step on. So while Loopback isn't on yet, Install gets the app
first, over whatever VPN is on, then asks to turn on Loopback. siboot keeps
each download: when GitHub can't be reached, it installs the copy it kept. A
custom IPA from Files needs no download at all, and the install line itself
falls back to jsDelivr. So does JIT's developer disk image, which comes from
doronz88/DeveloperDiskImage on raw.githubusercontent.com (SideInstaller #179:
GitHub answered HTTP 504).

Where Apple too is only reached through that VPN, turn on Settings › iPhone ›
**Pause to switch VPNs** (off by default). An install over Loopback then opens
the device link, waits while you turn on your own VPN and tap Continue, signs
in, downloads and signs, and asks for Loopback again when there's an app to
install. It isn't needed with a pairing file that needs no VPN, and it covers
installs, not refreshes.

## Building

```sh
python3 ashell/build.py
```

writes `bin/siboot.zip` (the same bytes from the same files) and puts its
SHA-256 and version into `install.sh`. The version is `VERSION` in
`siboot/__init__.py`.

Pushing main publishes it: `install.sh` and `bin/siboot.zip` are read from it
(`BRANCH`), by the install line and by `siboot update`. raw.githubusercontent.com
caches each file for about 5 minutes and jsDelivr for 12 hours, so after a
push, purge them on jsDelivr
(`https://purge.jsdelivr.net/gh/vaeann/siboot@main/ashell/install.sh` and
`…/ashell/bin/siboot.zip`). A copy that doesn't match install.sh's SHA-256 is
passed over for the next host.

## Tests

```sh
cd ashell
for t in tests/test_*.py; do python3 -I "$t"; done
```

They want Python 3.13 or later (the stand-in iPhone's TLS-PSK uses `ssl`'s PSK
callbacks; the rest also runs on 3.12), `cryptography` (a-Shell's 3.4.8 is
what they're run with), and OpenSSL 3 and `dash` on the PATH. With these three
set, the Python is checked against Rust, else those tests skip:

```sh
# SRP, SipHash and OPACK against the rootshell build's own code
mkdir -p tests/peers/oracle/main-src
for f in srp.rs siphash.rs pairing/opack.rs; do cp ../rootshell/src/$f tests/peers/oracle/main-src/; done
(cd tests/peers/oracle && cargo build --release)    # ORACLE=tests/peers/oracle/target/release/oracle
(cd tests/peers/smolpeer && cargo build --release)  # SMOLPEER=…/smolpeer: the TCP stack against smoltcp
(cd tests/peers/wgpeer && cargo build --release)    # WGPEER=…/wgpeer: the WireGuard server against boringtun
(cd ../rootshell && cargo build)                    # SIBOOT_RUST=../rootshell/target/debug/siboot: signatures
```

`SIBOOT_HOME` moves Documents/.siboot, and `SIBOOT_DEVICE=host:port` points
siboot at a stand-in iPhone (it passes the Wi-Fi and Loopback check, and
siboot starts no WireGuard server). `SIBOOT_DIRECT=address:port` is where a
lockdownd is dialled with no VPN instead of this machine's own addresses
(empty: nowhere, which the tests set, so none knocks on a Mac's own port
62078), and `SIBOOT_IOS=26.4` the iOS siboot takes itself to run on.
siboot runs from its source too, its page at the address it prints:

```sh
cd ashell && python3 -c "import sys; sys.path.insert(0, '.'); from siboot import launcher; sys.exit(launcher.run([]))"
```

## What's been tested

- **2.5.0** (December 2026), what SideInstaller 2.7.0 has for siboot.
  - A pairing file with a lockdown record connects
    [with no VPN](#with-no-vpn-a-pairing-file-with-a-lockdown-record), with
    Loopback as the backup.
  - [Sign-in](#signing-in-to-apple) gets past errors -20970 and -29004, and says
    why Apple couldn't be reached. Against Apple itself, from a Mac on 25
    December: a real account signed in, and seven sign-ins with made-up ones all
    got to the account check, after 1 to 26 identities.
  - Pairing takes five tries for the code, works on a Wi-Fi with IPv6 alone,
    says what to do when no port answers, and writes the pairing file into
    every copy of an app.
  - [Installs](#the-app): [Pause to switch VPNs](#where-github-is-blocked), an
    app made for a newer iOS stopped before it's signed, a Cancel that ends a
    download at once, and only the steps left at the end.
  - Tools: [a certificate from another device](#one-certificate-on-two-devices),
    [the versions this iOS runs](#sources), a search in [JIT](#jit), and
    [colors](#colors).
  - Fixed since 2.4.0: iOS 27.3 read as 28.3, a tunnel's heartbeat that went on
    after the tunnel closed, and a disk image cut short that was kept as whole.

  Tested against stand-ins: a lockdownd reached through the same kind of socket
  (at 127.0.0.1 in place of a Wi-Fi address), with networks that come and go; a
  GrandSlam that refuses identities; a developer portal, app sources and
  downloads that stall. SRP against two exchanges of Apple's CoreUtils, .p12
  files made by OpenSSL the current and the older way, the page's shades against
  SideInstaller's Swift code on 42,000 colors, and the page's new states in a
  browser. On a Mac with Python 3.15 and `cryptography` 3.4.8: 338 tests pass,
  none skipped (on 3.12, all but the three that need 3.13). Not yet run on an
  iPhone. The connection with no VPN was measured in SideInstaller, on an iPhone
  16 with iOS 27.3.1 over Wi-Fi; whether a-Shell gets the same is the first
  thing to try.
- **2.4.0** (December 2026), SideInstaller's Import pairing file: iOS 17 to
  26, which can't pair with themselves, connect with a pairing file made on a
  computer, RemotePairing or lockdown
  ([how](#below-ios-27-a-pairing-file-from-a-computer)), and JIT mounts Xcode's
  personalized disk image below iOS 26.4. Also on main since 2.3.0: JIT as
  StikDebug serves it, with a script per app, and JIT in LiveContainer
  ([JIT](#jit), from siboot X); the pairing service looked for as BariStore
  1.3.3 does, Wi-Fi on any `en`, and SideInstaller handed the certificate it
  was signed with (siboot X); ani2.iloader.app, and Xcode's certificates left
  out of revoking (iLoader 2.4.4, isideload). Tested against a stand-in
  lockdownd (TLS with the file's host certificate, the heartbeat, two tunnels
  under one, a file it doesn't know, the hang-up of iOS 26.4) and a stand-in
  image mounter, and the import clicked through in a browser as iOS 18.5. On a
  Mac with Python 3.15 and `cryptography` 3.4.8: 215 tests pass, 11 skipped.
  Not yet run on an iPhone.
- **2.3.0** (December 2026), LocalDevVPN taken down from the App Store and
  sing-box MT going too: [Loopback](#loopback-wireguard) through WireGuard with siboot as
  its server; the check is a TCP connection back to siboot, and **Turn on
  Loopback** shows how wherever Loopback is off. The WireGuard server against boringtun
  (Cloudflare's WireGuard, what em_proxy runs on) playing the WireGuard app
  with SideStore.conf's keys: packets back swapped, 3,000 of 1,420 bytes
  whole, IPv6 dropped, the tunnel back at once after siboot or the app
  started again, or after the socket was taken; the port another app holds;
  Mobile Data Mode not offered through WireGuard. On a Mac with Python 3.15
  and `cryptography` 3.4.8: 164 tests pass, 5 skipped. Not yet run on an
  iPhone with WireGuard.
- **2.2.0** (December 2026), SideInstaller's Mobile Data Mode (beta): on
  mobile data without Wi-Fi, what you start offers it, has Airplane Mode turned
  on for the tunnel and off for the internet, and keeps the tunnel
  ([how](#mobile-data-mode-beta)); a refused dial on mobile data no longer
  searches the other ports; pairing says it needs Wi-Fi. Tested with a stand-in
  network (ifconfig's text for Wi-Fi, mobile data and Airplane Mode) and
  iPhone: whole installs and tasks through the popups, declining, the kept
  tunnel, the page's own loads, `siboot refresh` without the page, and the
  page clicked through in a browser. On a Mac with Python 3.15 and
  `cryptography` 3.4.8: 145 tests pass, 5 skipped. Not yet run on an iPhone.
- **2.1.1** (December 2026), SideInstaller 2.4.2's fixes for what siboot
  shares: SideStore's certificate from SideStore builds on AltSign, which
  write it with the empty password ("Wrong password" before; SideInstaller
  #130), and JIT's developer disk image from jsDelivr when GitHub doesn't
  answer (#179); My apps links the Shortcut for `siboot refresh`. Tested
  against SideInstaller's p12 fixtures (AltSign's, OpenSSL 1.x's 3DES and RC2,
  SideStore 0.6.4's unencrypted one), OpenSSL's and LibreSSL's reading of
  them, RFC 2268's RC2 vectors, and a stand-in GitHub answering 504. On a Mac
  with Python 3.15 and `cryptography` 3.4.8: 132 tests pass, 5 skipped (the
  Rust oracles and smolpeer, not built here). Not yet run on an iPhone.
- **2.1.0** (December 2026), from what people reported on Discord:
  `siboot refresh` (and `refresh` typed in siboot's window) for a Shortcut, as
  BariStore's `baristore refresh` does it; pairing that makes its sockets again
  after iOS stopped a-Shell (the Picture in Picture closed), says so in its
  popup, and lists what to check when "Pair with siboot" doesn't show; an
  IPA's Apple Watch app and what macOS added to it (`__MACOSX/`, `._` files:
  Nightflix's newest IPA) left out of signing. On a Mac with Python 3.15 and
  `cryptography` 3.4.8 and 51: 121 tests pass, 5 skipped (the Rust oracles
  and smolpeer, not built here). `Page.test_actions` failed in the whole run
  on 2.0.1, its first install ending before the second asked; that install
  now waits. Not yet run on an iPhone.
- **2.0.1** (December 2026), BariStore 1.3.0 and 1.3.1's fixes for what siboot
  shares: a code Apple sends by text message or call signs in (2.0.0's HTTP
  client failed every such request with "'Headers' object is not iterable";
  BariStore's test of Apple's endpoints over the real client now runs here
  too, and failed on 2.0.0), a-Shell mini named as the iPhone names it, and
  the install lines outside a-Shell. 113 tests pass on a Mac. Not yet run in
  a-Shell mini.
- **2.0.0** (December 2026), on a Mac, with Python 3.15 and 3.12 and
  `cryptography` 3.4.8: 108 tests, none skipped. BariStore's engine tests:
  sign-in against a scripted GrandSlam, the tunnel and TLS-PSK against a
  stand-in iPhone and OpenSSL, JIT serving, the TCP stack against smoltcp,
  code signing against OpenSSL and page for page against the rootshell
  build's Rust signer, SRP, SipHash and OPACK against the rootshell build's
  Rust, and a whole pairing: the announcement to a stand-in mDNSResponder, a
  mock iPhone tapping it and typing the code. siboot's: the rootshell build's
  Rust tests, ported; each app signed with a stand-in developer portal
  (SideStore's group and `ALTCertificate.p12`, AltStore's sealed pairing,
  LiveContainer's SideStore inside, Madeira's Increased Memory Limit, a free
  team out of App IDs); every hand-over written into a stand-in container;
  downloads checked and kept; sources; the page's server (its key, Host and
  Origin checks, uploads, actions); installs through all eight steps
  (SideStore, the IPA got before Loopback where GitHub is blocked and a
  download there that broke off, a custom IPA and its App ID question, Cancel
  while a popup waits); My apps' refresh,
  SideStore's certificate, the pairing written into apps; and the install line
  piped into dash against a local server (a bad copy passed over, siboot
  started at its end and quit from its page), the command it leaves,
  `siboot update`, and siboot run from that command, found again
  from a second one, and quit. The page in a browser at iPhone size, on
  siboot's Python server: every tab, the install up to the pairing popup and
  its Cancel; Tools › Pairing with a stand-in for the pairing (no
  announcement): the code on the page and on the Picture in Picture's canvas,
  its Show Picture in Picture button, Cancel; SideStore's certificate off
  a-Shell; Settings, its log and Quit.
- **On an iPhone** (the test line, 1 December 2026): the install line, after
  its heredoc was taken out (a-Shell's `cat` read the terminal and the line
  hung), and siboot running after it.
- **Not yet run in a-Shell on an iPhone**: the install line opening siboot,
  `internalbrowser`,
  `openurl`, the Picture in Picture during pairing, signing and installing,
  the hand-overs, refreshes, JIT, and SideStore's certificate through Safari.
  BariStore runs the same engine in a-Shell (the install line, its page in
  a-Shell's browser, pairing with the Picture in Picture, sign-in, signing and
  installing, a refresh from a Shortcut, seen working on its owner's iPhone);
  the zip siboot imports from is new to it.
