"""One pairing: announce siboot as a pairable host, wait for the device to
tap "Pair with siboot", run pair-setup, save the pairing file.

What every rule here is for (each one was a failure on BariStore's owner's iPhone
before it was a rule; PAIRING.md tells the whole story):

* A fresh host identity for every pairing. The device keeps the identity it
  paired with; one it already holds is not listed again, or its entry opens
  pair-verify, which a pairable host does not answer: "tapping does nothing".
* TTL 120 s, sent every second for the first 30 s and every 3 s after.
  mDNSResponder takes a response that did not come as a multicast only while
  a question of its own is open (Settings' Developer Mode page asks while it
  is shown), so the entry appears within a second of the page asking; and an
  entry left behind when a-Shell is stopped dies within two minutes.
* Goodbyes (TTL 0) through every way when it ends, and at the next start for
  whatever the last one left announced (`live.json`), so no entry points at a
  closed port.
* The code is made when the device sends pair-setup M1 (after the tap), as
  siboot always did; a wrong code means a new one at the next try.
* a-Shell must keep running while Settings is in front: that is the page's
  job (a silent sound and Picture in Picture, PAIRING.md); a second that took
  much longer than a second is reported as a suspension (`on_suspend`, for
  the page to say why "Pair with siboot" didn't show).
* Every socket made again after a suspension, and when they stop working: iOS
  takes a suspended app's sockets (the listener then shows readable and
  accepts nothing, and the sends fail). The same name, on the same port
  while it's free, announced every second again for 30 s.
"""

import json
import os
import random
import select
import socket
import threading
import time

from . import host, identity, mdns, netinfo, ways

FAST_FOR = 30.0
SERVICE = identity.SERVICE_TYPE + ".local"


def new_code():
    return "%06d" % random.SystemRandom().randrange(1000000)


def listen(prefer=None):
    """A TCP listener on every address (IPv6 dual-stack when there is IPv6),
    on `prefer` while it's free (the port announced already), else on a
    random port from 49200 to 61199."""
    last = None
    for i in range(30):
        port = prefer if prefer and i == 0 else random.randint(49200, 61199)
        for family in (socket.AF_INET6, socket.AF_INET):
            s = None
            try:
                s = socket.socket(family, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                    s.bind(("::", port))
                else:
                    s.bind(("0.0.0.0", port))
                s.listen(4)
                s.setblocking(False)
                return s
            except OSError as e:
                last = e
                if s is not None:
                    s.close()
    raise OSError("无法监听：%s" % ways.err_text(last))


class Announcer:
    """state: starting → announcing → connected → code → paired, or failed /
    stopped. Callbacks: on_state(state, text), on_log(text),
    on_suspend(seconds) (a-Shell was stopped that long)."""

    def __init__(self, data_dir, name="siboot", way_ids=ways.DEFAULT, ttl=120, interval=3.0,
                 on_state=None, on_log=None, net_info=None, on_suspend=None):
        self.dir = data_dir
        self.name = name
        self.way_ids = list(way_ids)
        self.ttl = ttl
        self.interval = interval
        self.on_state = on_state or (lambda state, text: None)
        self.log = on_log or (lambda text: None)
        self.on_suspend = on_suspend or (lambda seconds: None)
        self.info = net_info
        self.state = "starting"
        self.code = ""
        self.tries = 0
        self.peer = None
        self.record = None
        self.error = ""
        self.ways = []
        self.listener = None
        self.ann = None
        self.stop_flag = threading.Event()
        self.thread = None
        self.started = 0.0
        self.fast_since = 0.0       # every second for FAST_FOR from here: the start, or sockets made again
        self.label = ""
        self.sent_once = False      # an announcement got through: Local Network access is there
        self.renew = threading.Event()      # the sockets are to be made again
        self.accept_fails = 0

    def _set(self, state, text=""):
        self.state = state
        self.on_state(state, text)

    # -- start ----------------------------------------------------------------------

    def start(self):
        os.makedirs(self.dir, exist_ok=True)
        self.sweep()
        net = ways.Net(self.info or netinfo.discover())
        if not net.joined:
            self.error = "没有 Wi-Fi 地址：请加入 Wi-Fi"
            self._set("failed", self.error)
            return False
        self.ways = self._open_ways(net)
        if not self.ways:
            self.error = "在此网络上无法广播配对主机"
            self._set("failed", self.error)
            return False
        self.identity = identity.HostIdentity.generate()
        self.listener = listen()
        self.label = "siboot-%s.local" % self.identity.identifier.lower().replace("-", "")[:8]
        self._announcement(net, self.listener.getsockname()[1])
        self.started = self.fast_since = time.time()
        self.log("announcing “%s” on port %d through %s; %s, TTL %d s" % (
            self.name, self.ann.port, ", ".join(w.id for w in self.ways), net.described(), self.ttl))
        self._set("announcing")
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        threading.Thread(target=self._watch, daemon=True).start()
        return True

    def _open_ways(self, net):
        opened = []
        for wid in net.ways(self.way_ids):
            w = ways.Way(net, wid)
            try:
                w.open()
                opened.append(w)
            except (OSError, ValueError) as e:
                self.log("way %s not used: %s" % (wid, ways.err_text(e) if isinstance(e, OSError) else e))
        return opened

    def _announcement(self, net, port):
        self.ann = mdns.Announcement(SERVICE, self.identity.identifier, self.label, [net.ip] if net.ip else [], port,
                                     self.identity.txt(self.name), [] if net.ip else net.v6_global)
        self._remember()

    # -- the loop ---------------------------------------------------------------------

    def _send(self, ttl):
        """The announcement through every way; whether any got through."""
        packet = self.ann.packet(ttl)
        through = False
        for w in self.ways:
            before = w.sent
            err = w.send(packet)
            through = through or w.sent > before
            if err and w.failed == 1:
                self.log("way %s: %s" % (w.id, err))
        if through:
            self.sent_once = True
        return through

    def _loop(self):
        due = next_renew = 0.0
        misses = 0          # sends in a row that got nowhere, after some got through
        try:
            while not self.stop_flag.is_set():
                now = time.time()
                if self.renew.is_set() and now >= next_renew:
                    self.renew.clear()
                    next_renew = now + 3.0          # at most once every 3 s
                    if self._reopen():
                        due = 0.0
                    else:
                        self.renew.set()
                if now >= due:
                    if self._send(self.ttl):
                        misses = 0
                    elif self.sent_once:
                        misses += 1
                        if misses == 3:             # once until one gets through again
                            self.log("3 announcements in a row got nowhere: making the sockets again")
                            self.renew.set()
                    due = now + (1.0 if now - self.fast_since < FAST_FOR else self.interval)
                for w in self.ways:
                    w.drain()
                got = self._accept()
                if got is None:
                    continue
                conn, addr = got
                self.log("the device connected from %s" % ways.for_log(addr))
                self._set("connected")
                threading.Thread(target=self._session, args=(conn,), daemon=True).start()
        finally:
            self._close()

    def _accept(self):
        """(conn, addr) when the device connects within 0.2 s, else None. A
        listener that fails 3 times in a row (iOS took it: it shows readable
        and accepts nothing) is made again; never a busy loop."""
        try:
            if not select.select([self.listener], [], [], 0.2)[0]:
                self.accept_fails = 0
                return None
            got = self.listener.accept()
            self.accept_fails = 0
            return got
        except (OSError, ValueError) as e:
            self.accept_fails += 1
            if self.accept_fails == 3:
                self.log("the listener failed (%s): making it again" % (
                    ways.err_text(e) if isinstance(e, OSError) else e))
                self.renew.set()
            time.sleep(0.2)
            return None

    def _reopen(self):
        """Every socket made again: the same name and identity, on the same
        port while it's free, announced every second again. False when it
        can't be yet (no Wi-Fi): tried again 3 s later."""
        net = ways.Net(self.info or netinfo.discover())
        fresh = self._open_ways(net) if net.joined else []
        if not fresh:
            self.log("can't announce again yet: %s" % ("no way opens" if net.joined else "no Wi-Fi address"))
            return False
        for w in self.ways:
            w.close()
        self.ways = fresh
        try:
            self.listener.close()
        except OSError:
            pass
        self.accept_fails = 0
        try:
            self.listener = listen(self.ann.port)
        except OSError as e:
            self.log("can't listen again yet: %s" % e)
            return False
        self._announcement(net, self.listener.getsockname()[1])
        self.fast_since = time.time()
        self.log("announcing again on port %d through %s; %s" % (
            self.ann.port, ", ".join(w.id for w in self.ways), net.described()))
        return True

    def _issue(self):
        self.code = new_code()
        self.tries += 1
        self.log("pairing code made (try %d)" % self.tries)
        self._set("code", self.code)
        return self.code

    def _session(self, conn):
        conn.setblocking(True)
        conn.settimeout(300)
        h = host.PairableHost(conn, self.identity, self.name, self.log)
        try:
            peer = h.accept(self._issue)
        except host.WrongCode:
            self.log("wrong code typed on the device; the next try gets a new one")
            self._set("wrong")
        except (host.PairError, OSError, ValueError) as e:
            self.log("connection ended: %s" % e)
            if self.state in ("connected", "code"):
                self._set("announcing")
        else:
            self._paired(peer)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _paired(self, peer):
        self.peer = peer
        self.record = identity.PairingRecord(self.identity, peer)
        self.log("paired with %s (%s) in %.1f s" % (peer.name, peer.model, time.time() - self.started))
        self._set("paired", peer.name)
        self.stop_flag.set()

    def _watch(self):
        """A second that took much longer than a second: iOS stopped a-Shell
        (no Picture in Picture played). Nothing was announced meanwhile and
        iOS may have taken the sockets: they're made again."""
        last = time.time()
        while not self.stop_flag.wait(1.0):
            now = time.time()
            if now - last > 3.5:
                gone = now - last - 1
                self.log("a-Shell was suspended for %.0f s: nothing was announced meanwhile" % gone)
                self.renew.set()
                self.on_suspend(gone)
            last = now

    # -- the end -----------------------------------------------------------------------

    def _close(self):
        for _ in range(2):
            self._send(0)
        for w in self.ways:
            w.close()
        try:
            self.listener.close()
        except OSError:
            pass
        self._forget()
        self.log("announcement withdrawn")
        if self.state not in ("paired", "failed"):
            self._set("stopped")

    def stop(self):
        self.stop_flag.set()
        if self.thread:
            self.thread.join(5)

    def wait(self, timeout=None):
        if self.thread:
            self.thread.join(timeout)
        return self.state

    # -- what an earlier start left announced --------------------------------------------

    def _live(self):
        return os.path.join(self.dir, "live.json")

    def _remember(self):
        a = self.ann
        try:
            with open(self._live(), "w") as f:
                json.dump({"service": a.service, "instance": a.instance, "host": a.host, "addresses": a.addresses,
                           "addresses6": a.addresses6, "port": a.port, "txt": a.txt,
                           "ways": [w.id for w in self.ways]}, f)
        except OSError:
            pass

    def _forget(self):
        try:
            os.remove(self._live())
        except OSError:
            pass

    def sweep(self):
        """Goodbyes for a name the last run left announced (a-Shell closed
        or suspended before its own goodbye)."""
        try:
            with open(self._live()) as f:
                r = json.load(f)
        except (OSError, ValueError):
            return
        a = mdns.Announcement(r["service"], r["instance"], r["host"], r["addresses"], r["port"],
                              [tuple(kv) for kv in r["txt"]], r.get("addresses6") or [])
        net = ways.Net(self.info or netinfo.discover())
        for wid in dict.fromkeys(r.get("ways", []) + list(ways.WAYS)):
            w = ways.Way(net, wid)
            try:
                w.open()
            except (OSError, ValueError):
                continue
            for _ in range(2):
                w.send(a.packet(0))
            w.close()
        self._forget()
        self.log("withdrew “%s”, left announced by an earlier run" % dict(a.txt).get("name", a.instance))
