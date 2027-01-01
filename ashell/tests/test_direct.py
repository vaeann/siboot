"""The way to this iPhone with no VPN (a pairing file with a lockdown record,
on Wi-Fi or Personal Hotspot): which of its addresses are used, the tunnel
over the real socket (an IPv6 one bound to lo0) against a stand-in lockdownd,
what gives up when, and what the app dials first, falls back to and asks
for."""

import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402  (a scratch SIBOOT_HOME)
from siboot import app as app_mod, catalog, handoff, install, main  # noqa: E402
from siboot.apple import gsa, portal  # noqa: E402
from siboot.device import lockdown, services, session  # noqa: E402
from siboot.pairing import flow, identity, netinfo, verify  # noqa: E402
from test_import import KEYS, RSD_PORT, UDID, Keys, MockLockdownd, first_packet  # noqa: E402

DARWIN = sys.platform == "darwin"

LO = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n"
EN0 = ("en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
       "\tinet6 fe80::1c2:3ff:fe4a:5b6c%en0 prefixlen 64 secured scopeid 0xc\n"
       "\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n")
EN0_V6 = ("en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
          "\tinet6 fe80::1c2:3ff:fe4a:5b6c%en0 prefixlen 64 secured scopeid 0xc\n"
          "\tinet6 2607:fb90:1234:5678::9 prefixlen 64 autoconf secured\n")
EN2 = ("en2: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
       "\tinet 192.168.7.4 netmask 0xffffff00 broadcast 192.168.7.255\n")
EN5_LINK_LOCAL = ("en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
                  "\tinet6 fd12:3456:789a::1 prefixlen 64\n"
                  "\tinet 169.254.10.9 netmask 0xffff0000 broadcast 169.254.255.255\n")
HOTSPOT = ("bridge100: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
           "\tinet 172.20.10.1 netmask 0xfffffff0 broadcast 172.20.10.15\n")
CELL = "pdp_ip0: flags=8011<UP,POINTOPOINT,MULTICAST> mtu 1450\n\tinet 10.20.30.40 --> 10.20.30.40 netmask 0xffffffff\n"
WIREGUARD = "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420\n\tinet 10.7.0.10 --> 10.7.0.10 netmask 0xffffffff\n"
AP = "ap1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.2.1 netmask 0xffffff00\n"


class Addresses(unittest.TestCase):
    def test_wifi_first_then_the_hotspot(self):
        self.assertEqual(netinfo.direct_of(LO + HOTSPOT + EN2 + CELL + WIREGUARD + EN0),
                         [("en0", "192.168.1.20"), ("en2", "192.168.7.4"), ("bridge100", "172.20.10.1")])

    def test_what_lockdownd_turns_down_is_left_out(self):
        self.assertEqual(netinfo.direct_of(LO + CELL + WIREGUARD + EN5_LINK_LOCAL + AP + EN0_V6), [])

    def test_direct_sources_are_wifi_then_bridge100_only(self):
        self.assertEqual(netinfo.direct_sources_of(LO + HOTSPOT + EN2 + CELL + WIREGUARD + EN0),
                         [("en0", "192.168.1.20"), ("bridge100", "172.20.10.1")])
        self.assertEqual(netinfo.direct_sources_of(LO + CELL + HOTSPOT), [("bridge100", "172.20.10.1")])
        self.assertEqual(netinfo.direct_sources_of(LO + CELL), [])

    def test_the_hotspot_alone_on_mobile_data(self):
        self.assertEqual(netinfo.direct_of(LO + CELL + HOTSPOT), [("bridge100", "172.20.10.1")])
        links = netinfo.links_of(LO + CELL + HOTSPOT)
        self.assertEqual((links.wifi, links.mobile, links.hotspot), (False, True, True))
        self.assertEqual(links.summary(), "Wi-Fi 关，移动数据 开，个人热点开")
        self.assertEqual([netinfo.network_name(i) for i in ("en0", "en2", "bridge100")],
                         ["Wi-Fi", "Wi-Fi", "个人热点"])

    def test_a_wifi_that_gives_only_ipv6(self):
        self.assertTrue(netinfo.links_of(LO + EN0_V6).wifi)
        # Link-local alone needs no network, and iOS has fd… addresses of its own on other interfaces.
        self.assertFalse(netinfo.links_of(LO + EN5_LINK_LOCAL).wifi)
        with mock.patch.object(netinfo, "run_ifconfig", lambda: (LO + EN0_V6, "test")):
            info = netinfo.discover()
        self.assertIsNone(info["wifi"])
        self.assertEqual((info["wifi6"]["iface"], info["wifi6"]["addrs"]), ("en0", ["2607:fb90:1234:5678::9"]))
        self.assertEqual(info["v6"], "fe80::1c2:3ff:fe4a:5b6c")
        for address, want in (("2001:db8::1", True), ("fd00::1", True), ("fe80::1", False), ("::1", False),
                              ("192.168.1.1", False), ("nonsense", False)):
            self.assertIs(netinfo.routable6(address), want, address)

    def test_without_ifconfig_the_systems_own_address(self):
        with mock.patch.object(netinfo, "run_ifconfig", lambda: ("", "no output")):
            for route, want in (("192.168.1.20", [("?", "192.168.1.20")]), ("10.7.0.10", []), (None, [])):
                with mock.patch.object(netinfo, "route_address", lambda: route):
                    self.assertEqual(netinfo.direct_addresses(), want)

    def test_lockdownds_port_at_each(self):
        with mock.patch.dict(os.environ), mock.patch.object(netinfo, "direct_addresses",
                                                            lambda: [("en0", "192.168.1.20")]):
            self.assertEqual(session.direct_endpoints(), [], "the tests' own setting: none")
            del os.environ["SIBOOT_DIRECT"]
            self.assertEqual(session.direct_endpoints(), [("en0", "192.168.1.20", 62078)])
            os.environ["SIBOOT_DEVICE"] = "127.0.0.1:1"
            self.assertEqual(session.direct_endpoints(), [], "a stand-in iPhone is reached its own way")
            os.environ["SIBOOT_DIRECT"] = "127.0.0.1:99"
            self.assertEqual(session.direct_endpoints(), [("lo0", "127.0.0.1", 99)])


class Memory(unittest.TestCase):
    def tearDown(self):
        session.direct_ended(True)

    def test_a_failure_counts_only_where_it_happened(self):
        wifi = [session.DirectAt("en0", "192.168.1.20", 62078)]
        both = wifi + [session.DirectAt("bridge100", "172.20.10.1", 62078)]
        self.assertFalse(session.direct_failed(wifi))
        session.direct_ended(False, wifi)
        self.assertTrue(session.direct_failed(list(wifi)))
        self.assertFalse(session.direct_failed(both), "the hotspot came on: a fresh start")
        self.assertFalse(session.direct_failed([]))
        session.direct_ended(True, wifi)
        self.assertFalse(session.direct_failed(wifi))

    def test_which_files_need_no_vpn(self):
        host = identity.HostIdentity.generate()
        lockdown_only = identity.PairingRecord(None, identity.Peer(), lockdown=KEYS.record())
        remote_only = identity.PairingRecord(host, identity.Peer())
        both = identity.PairingRecord(host, identity.Peer(), lockdown=KEYS.record())
        with mock.patch.dict(os.environ, SIBOOT_IOS="27.3"):
            self.assertEqual([flow.opens_directly(r) for r in (lockdown_only, remote_only, both, None)],
                             [True, False, True, False])
            self.assertEqual([flow.backup_opens(r) for r in (lockdown_only, remote_only, both)], [False, True, True])
        with mock.patch.dict(os.environ, SIBOOT_IOS="26.3"):
            self.assertTrue(flow.opens_directly(None), "a file is to be imported: nothing is asked for before it's known")
            self.assertTrue(flow.backup_opens(lockdown_only))


@unittest.skipUnless(DARWIN, "IPV6_BOUND_IF is Darwin's")
class DirectTunnel(unittest.TestCase):
    """Over the real socket, to 127.0.0.1 in place of a Wi-Fi address."""

    def setUp(self):
        self.mocks = []

    def tearDown(self):
        for d in self.mocks:
            d.stop()

    def lockdownd(self, keys=KEYS, **kw):
        d = MockLockdownd(keys, **kw)
        d.start()
        self.mocks.append(d)
        return d

    @staticmethod
    def record():
        return identity.PairingRecord(None, identity.Peer(udid=UDID), lockdown=KEYS.record(), imported="p.plist")

    @staticmethod
    def at(port):
        return session.DirectAt("en0", "127.0.0.1", port)

    def test_the_socket(self):
        listener = socket.create_server(("127.0.0.1", 0))
        s = lockdown.direct_socket("127.0.0.1", listener.getsockname()[1])
        taken, peer = listener.accept()
        try:
            self.assertEqual(peer[0], "127.0.0.1", "the iPhone's own address is what lockdownd sees")
            self.assertEqual(s.family, socket.AF_INET6)
            self.assertEqual(s.getsockopt(socket.IPPROTO_IPV6, lockdown.IPV6_BOUND_IF), socket.if_nametoindex("lo0"))
        finally:
            s.close()
            taken.close()
            listener.close()

    def test_the_tunnel(self):
        d = self.lockdownd()
        t = session.Tunnel(self.record(), self.at(d.port))
        try:
            self.assertEqual((t.route, t.rsd_port), ("direct", RSD_PORT))
            self.assertIsNotNone(first_packet(t, d))
            self.assertEqual(d.errors, [])
            self.assertEqual(d.started, [lockdown.HEARTBEAT, lockdown.CORE_DEVICE_PROXY], "the heartbeat first")
            self.assertEqual(list(lockdown._beats), [("direct", KEYS.host_id)])
        finally:
            t.close()
        self.assertEqual(lockdown._beats, {})

    def test_closing_it_ends_its_connection(self):
        d = self.lockdownd()
        t = session.Tunnel(self.record(), self.at(d.port))
        t.close()
        for _ in range(60):
            if not any(th.name in ("tunnel-in", "tunnel-out") for th in threading.enumerate()):
                break
            time.sleep(0.05)
        self.assertFalse([th.name for th in threading.enumerate() if th.name.startswith("tunnel-")])

    def test_a_record_lockdownd_does_not_know(self):
        d = self.lockdownd(Keys())
        with self.assertRaises(session.NotPaired):
            session.Tunnel(self.record(), self.at(d.port))

    def test_hung_up_on_says_nothing_of_loopback(self):
        # Reported on Personal Hotspot with iOS 27.2 (ldprobe#1).
        d = self.lockdownd(hang_up=True)
        with self.assertRaises(session.OpenError) as e:
            session.Tunnel(self.record(), self.at(d.port))
        self.assertNotIsInstance(e.exception, session.LockdownClosed)
        self.assertIn("挂断", str(e.exception))

    def test_nothing_there(self):
        s = socket.create_server(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaises(session.OpenError) as e:
            session.Tunnel(self.record(), self.at(port))
        self.assertIn("拒绝", str(e.exception))

    def test_no_setup_limit(self):
        self.assertFalse(hasattr(lockdown, "Limit"))

WIFI, OTHER_WIFI = LO + EN0, LO + EN0.replace("192.168.1.", "10.0.0.")
MOBILE, MOBILE_HOTSPOT = LO + CELL, LO + CELL + HOTSPOT
AT_WIFI = session.DirectAt("en0", "192.168.1.20", 62078)
AT_OTHER = session.DirectAt("en0", "10.0.0.20", 62078)
AT_HOTSPOT = session.DirectAt("bridge100", "172.20.10.1", 62078)
LOOPBACK_AT = session.LockdownAt("10.7.0.1", 62078)
REMOTE_AT = ("10.7.0.1", 49152)


class Dialled:
    """A tunnel stood in for: open until it's closed."""
    udid, services = UDID, {}

    def __init__(self, where):
        self.where, self.alive, self.properties = where, True, {}
        self.tunnel = type("T", (), {"route": "direct" if isinstance(where, session.DirectAt)
                                     else "lockdown" if isinstance(where, session.LockdownAt)
                                     else "RemotePairing"})()
        # Session.direct: (record, LockdownAt) on the direct route, else None.
        self.direct = (None, where) if isinstance(where, session.DirectAt) else None

    def close(self):
        self.alive = False


class Way(unittest.TestCase):
    """What the app dials with a pairing file that needs no VPN, on an iPhone
    whose network is ifconfig's text (`net`), its loopback `up` or not, and
    whose tunnels open unless their address is in `fails`."""

    def setUp(self):
        self.stack, self.env = [], {k: os.environ.pop(k, None) for k in ("SIBOOT_DIRECT", "SIBOOT_IOS")}
        os.environ["SIBOOT_IOS"] = "27.3"
        self.net, self.up, self.fails, self.dials, self.lines = WIFI, False, {}, [], []
        self.patch(netinfo, "run_ifconfig", lambda: (self.net, "test"))
        self.patch(session, "vpn_up", lambda tries=2, quiet=False: self.up)
        self.patch(session, "loopback_kind", lambda: session.WIREGUARD)
        self.patch(session, "endpoint", lambda progress=None: REMOTE_AT)
        self.patch(services, "device_values", lambda s: {"DeviceName": "Tom's iPhone", "ProductVersion": "27.3"})
        self.patch(app_mod, "log", self.lines.append)

        def developer_mode(s):
            if not s.alive:
                raise OSError("the tunnel closed")
            return True

        def dial(record, where):
            self.dials.append(where)
            if where in self.fails:
                raise self.fails[where]
            return Dialled(where)

        self.patch(services, "developer_mode", developer_mode)
        self.patch(session, "Session", dial)
        host = identity.HostIdentity.generate()
        self.lockdown_only = identity.PairingRecord(None, identity.Peer(udid=UDID), lockdown=KEYS.record(),
                                                    imported="iPhone.plist")
        self.both = identity.PairingRecord(host, identity.Peer(udid=UDID), lockdown=KEYS.record(),
                                           imported="iLoader.plist")
        self.record = self.both
        verify.clear()
        self.patch(flow, "load_record", lambda: self.record)
        session.direct_ended(True)

    def patch(self, owner, name, value):
        p = mock.patch.object(owner, name, value)
        p.start()
        self.stack.append(p)

    def tearDown(self):
        for p in reversed(self.stack):
            p.stop()
        for k, v in self.env.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v
        session.direct_ended(True)

    def start(self, job=lambda a: a.device_for_tool() and "read", app=None, quiet=False):
        self.app = app or app_mod.App()
        self.assertTrue(self.app.spawn_task("apps", "Reading the iPhone", job, quiet=quiet))
        return self.app

    def until(self, cond, what):
        for _ in range(200):
            v = cond(self.app.snapshot())
            if v:
                return v
            time.sleep(0.02)
        self.fail("timed out: %s; %s" % (what, self.app.snapshot()["question"]))

    def ended(self):
        self.until(lambda s: not self.app.busy(), "the task's end")
        return self.app.snapshot()["task"]

    def question(self, **want):
        return self.until(lambda s: s["question"] if s["question"] and all(
            s["question"].get(k) == v for k, v in want.items()) else None, "a question: %s" % want)

    # ------------------------------------------------------------ the order

    def test_with_no_vpn_first_loopback_on_or_not(self):
        self.up = True
        self.start()
        self.assertEqual(self.ended()["result"], "read")
        self.assertEqual(self.dials, [AT_WIFI])
        d = self.app.snapshot()["device"]
        self.assertEqual((d["reach"], d["direct"], d["backup"], d["ios"]), ("direct", True, True, "27.3"))
        self.assertEqual(d["direct_via"], "wifi")

    def test_the_hotspot_on_mobile_data(self):
        self.net = MOBILE_HOTSPOT
        self.start()
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_HOTSPOT]))
        # Ann: cellular with the hotspot on read "Wi-Fi direct" up top.
        d = self.app.snapshot()["device"]
        self.assertEqual((d["reach"], d["direct_via"]), ("direct", "hotspot"))

    def test_wifi_then_the_hotspot_then_the_backup(self):
        self.net, self.up = WIFI + HOTSPOT, True
        self.fails = {AT_WIFI: session.OpenError("hung up"), AT_HOTSPOT: session.OpenError("reset")}
        self.start()
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_WIFI, AT_HOTSPOT, REMOTE_AT]))
        d = self.app.snapshot()["device"]
        self.assertEqual((d["reach"], d["via"]), ("backup", "WireGuard"))

    def test_where_it_failed_the_backup_goes_first(self):
        self.up = True
        self.fails = {AT_WIFI: session.OpenError("hung up")}
        app = self.start()
        self.ended()
        app.drop_session()
        self.dials.clear()
        self.start(app=app)
        self.assertEqual((self.ended()["error"], self.dials), ("", [REMOTE_AT]))
        # On another network it's tried again, and what opened is kept.
        app.drop_session()
        self.dials.clear()
        self.net = OTHER_WIFI
        self.start(app=app)
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_OTHER]))
        # The backup on but not opening: the way with no VPN may by now.
        app.drop_session()
        session.direct_ended(False, [AT_OTHER])
        self.fails = {REMOTE_AT: session.OpenError("the listener moved"), LOOPBACK_AT: session.LockdownClosed("x")}
        self.dials.clear()
        self.start(app=app)
        self.assertEqual((self.ended()["error"], self.dials), ("", [REMOTE_AT, LOOPBACK_AT, AT_OTHER]))

    def test_a_self_paired_iphone_goes_through_loopback_alone(self):
        self.record = identity.PairingRecord(identity.HostIdentity.generate(), identity.Peer(udid=UDID))
        self.up = True
        self.start()
        self.assertEqual((self.ended()["error"], self.dials), ("", [REMOTE_AT]))
        self.assertEqual(self.app.snapshot()["device"]["direct"], False)

    def test_no_lockdown_record_mobile_data_still_offers_airplane_mode(self):
        # No direct way to put first: the loopback's Mobile Data Mode
        # offer is still the first popup on mobile data alone, Wi-Fi only.
        self.record = identity.PairingRecord(identity.HostIdentity.generate(), identity.Peer(udid=UDID))
        self.net, self.up = MOBILE, True
        self.patch(session, "loopback_kind", lambda: session.LOCALDEVVPN)
        self.start()
        q = self.question(kind="mobile", stage="offer")
        self.assertEqual(q["other"], "Use Wi-Fi Instead")
        self.assertNotIn("Hotspot", q["tip"])
        self.app.answer(q["id"], False)
        self.assertEqual((self.ended()["error"], self.dials), ("Cancelled.", []))

    def test_a_record_lockdownd_does_not_know(self):
        """Ann: StartSession refusing the record (InvalidHostID) marks it not
        this iPhone's and stops the task with the one popup -- it doesn't
        carry on over Loopback in the same task. A later task may still use
        the file's RemotePairing record, which is judged on its own."""
        self.fails = {AT_WIFI: session.NotPaired()}
        self.record = self.lockdown_only
        self.start()
        q = self.question(kind="pairing_refused")
        self.assertEqual(q["button"], "Import this iPhone's pairing file")
        self.app.answer(q["id"], False)
        self.assertEqual(self.ended()["error"], app_mod.NOT_THIS_IPHONE)
        self.assertEqual(verify.state_of(self.record, verify.LOCKDOWN), verify.REFUSED)
        self.assertFalse(session.direct_failed([AT_WIFI]))
        self.record, self.up = self.both, True
        self.dials.clear()
        self.start()
        self.assertEqual((self.ended()["error"], self.dials), ("", [REMOTE_AT]))
        self.assertEqual(verify.states(self.record),
                         {verify.LOCKDOWN: verify.REFUSED, verify.REMOTE: verify.VERIFIED})

    def test_hotspot_verification_in_a_task(self):
        """Ann's order with a file still to verify, on mobile data with
        Loopback on: the hotspot comes first and the dial itself verifies.
        Passing carries on with no popup; refused stops the task with the
        not-this-iPhone popup and Loopback is not used instead."""
        self.net, self.up = MOBILE_HOTSPOT, True
        self.start()
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_HOTSPOT]))
        self.assertEqual(verify.state_of(self.record, verify.LOCKDOWN), verify.VERIFIED)
        verify.clear()
        self.fails = {AT_HOTSPOT: session.NotPaired()}
        self.dials.clear()
        self.app.drop_session()
        self.start(app=self.app)
        q = self.question(kind="pairing_refused")
        self.app.answer(q["id"], False)
        self.assertEqual((self.ended()["error"], self.dials), (app_mod.NOT_THIS_IPHONE, [AT_HOTSPOT]))

    def test_a_stand_in_iphone_is_reached_its_own_way(self):
        with mock.patch.dict(os.environ, SIBOOT_DEVICE="127.0.0.1:1"):
            self.start()
            self.assertEqual((self.ended()["error"], self.dials), ("", [REMOTE_AT]))

    # ------------------------------------------------------------ the popups

    def test_join_wifi_closes_by_itself(self):
        # Mobile data alone, no bridge: Ann's hotspot popup, which the
        # bridge appearing closes by itself.
        self.net = MOBILE
        self.start()
        q = self.question(kind="mobile", stage="hotspot")
        self.assertEqual(self.dials, [])
        self.net = MOBILE_HOTSPOT
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_HOTSPOT]))
        self.assertIsNone(self.app.snapshot()["question"])

    def test_mobile_data_loopback_on_asks_for_the_hotspot_first(self):
        # Ann: direct first. The loopback on is only the backup, so on
        # mobile data alone the hotspot popup comes before Mobile Data
        # Mode; the bridge appearing dials direct, no Airplane Mode offer.
        self.net, self.up = MOBILE, True
        self.patch(session, "loopback_kind", lambda: session.LOCALDEVVPN)
        self.start()
        self.question(kind="mobile", stage="hotspot")
        self.assertEqual(self.dials, [])
        self.net = MOBILE_HOTSPOT
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_HOTSPOT]))

    def test_mobile_data_loopback_on_turns_the_hotspot_on_itself(self):
        # The same, with automatic hotspot on: the shortcut runs (here it
        # brings the bridge up) and the dial is direct, loopback untouched.
        self.net, self.up = MOBILE, True
        self.patch(session, "loopback_kind", lambda: session.LOCALDEVVPN)
        settings = app_mod.state.settings
        self.patch(app_mod.state, "settings",
                   lambda: dict(settings(), auto_hotspot=True))

        def shortcut(app, url):
            self.net = MOBILE_HOTSPOT
            return True

        self.patch(app_mod.App, "open_app", shortcut)
        self.start()
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_HOTSPOT]))
        self.assertNotIn("hotspot_steps", self.app.snapshot(),
                         "the old flow: no hotspot step anywhere")




    def test_couldnt_connect_waits_for_another_network(self):
        self.fails = {AT_WIFI: session.OpenError("hung up")}
        self.start()
        q = self.question(kind="connection", stage="failed")
        self.assertEqual(q["waiting"], app_mod.WAITING_BACKUP)
        self.assertEqual(self.app.snapshot()["device"]["reach"], "failed")
        self.net = LO            # Wi-Fi turned off, for the hotspot
        self.question(kind="connection", waiting=app_mod.WAITING_NETWORK)
        self.net = MOBILE_HOTSPOT
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_WIFI, AT_HOTSPOT]))
        d = self.app.snapshot()["device"]
        self.assertEqual((d["reach"], d["direct_via"]), ("direct", "hotspot"))

    def test_wifi_turned_off_while_its_old_address_is_dialled(self):
        # Ann: Wi-Fi turned off just before Install, its old address still
        # reported and dialled in vain -- by the time that fails it's
        # mobile data alone, so the hotspot turns on instead of a wait for
        # another network. The header, stale at Wi-Fi direct, says the
        # hotspot is needed while it opens, then hotspot direct.
        self.net, self.up = WIFI + CELL, False
        settings = app_mod.state.settings
        self.patch(app_mod.state, "settings",
                   lambda: dict(settings(), auto_hotspot=True))
        opened = []

        def dial(record, where):
            self.dials.append(where)
            if where == AT_WIFI:
                self.net = MOBILE       # Wi-Fi fully off during the dial
                raise session.OpenError("hung up")
            return Dialled(where)

        self.patch(session, "Session", dial)

        def shortcut(app, url):
            d = app.snapshot()["device"]
            opened.append((d["reach"], d["direct_via"]))
            self.net = MOBILE_HOTSPOT
            return True

        self.patch(app_mod.App, "open_app", shortcut)
        app = app_mod.App()
        with app.lock:
            app.i["device"].update(reach="direct", direct_via="wifi")
        self.start(app=app)
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_WIFI, AT_HOTSPOT]))
        self.assertEqual(opened, [("network", None)])
        d = self.app.snapshot()["device"]
        self.assertEqual((d["reach"], d["direct_via"]), ("direct", "hotspot"))
        self.assertIsNone(self.app.snapshot()["question"])

    def test_wifi_turned_off_under_the_wait_popup_turns_the_hotspot_on(self):
        # The same, one beat later: the old address already failed and the
        # wait-for-another-network popup is up when Wi-Fi goes fully off.
        # Mobile data alone then leaves that wait for the hotspot.
        self.net, self.up = WIFI + CELL, False
        self.fails = {AT_WIFI: session.OpenError("hung up")}
        settings = app_mod.state.settings
        self.patch(app_mod.state, "settings",
                   lambda: dict(settings(), auto_hotspot=True))
        opened = []

        def shortcut(app, url):
            opened.append(url)
            self.net = MOBILE_HOTSPOT
            return True

        self.patch(app_mod.App, "open_app", shortcut)
        self.start()
        self.question(kind="connection", stage="failed")
        self.net = MOBILE
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_WIFI, AT_HOTSPOT]))
        self.assertEqual(len(opened), 1)
        self.assertIsNone(self.app.snapshot()["question"])

    def test_cancelling_the_hotspot_doesnt_bounce_back_to_it(self):
        # No backup to fall back to: cancelling the hotspot popup leaves
        # the wait-for-a-network popup, and mobile data alone there must
        # not send it straight back to the hotspot popup, round and round.
        self.record, self.net, self.up = self.lockdown_only, MOBILE, False
        settings = app_mod.state.settings
        self.patch(app_mod.state, "settings",
                   lambda: dict(settings(), auto_hotspot=False))
        self.start()
        q = self.question(kind="mobile", stage="hotspot")
        self.app.answer(q["id"], None)
        q = self.question(kind="connection", stage="network")
        time.sleep(1.0)
        self.assertEqual(self.app.snapshot()["question"]["id"], q["id"])
        self.app.cancel_task()
        self.until(lambda s: not self.app.busy(), "the task's end")
        self.assertEqual(self.dials, [])

    def test_a_kept_direct_tunnel_is_not_asked_on_mobile_data_alone(self):
        # Ann: Wi-Fi turned off under the tunnel siboot kept -- asking it
        # whether it still answers took the probe's whole 10 seconds before
        # the hotspot. Its address is gone, so it's closed at once. On
        # Wi-Fi still, the kept tunnel is asked and reused as before.
        self.net, self.up = MOBILE, False
        settings = app_mod.state.settings
        self.patch(app_mod.state, "settings",
                   lambda: dict(settings(), auto_hotspot=True))
        self.patch(app_mod.App, "open_app",
                   lambda app, url: setattr(self, "net", MOBILE_HOTSPOT) or True)
        asked = []
        self.patch(services, "developer_mode",
                   lambda s: asked.append(s.where) or True)
        app = app_mod.App()
        kept = Dialled(AT_WIFI)
        app.session = kept
        started = time.monotonic()
        self.start(job=lambda a: a.device() and "read", app=app)
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_HOTSPOT]))
        self.assertLess(time.monotonic() - started, 5)
        self.assertFalse(kept.alive)
        self.assertEqual(asked, [AT_HOTSPOT], "the kept tunnel was never asked")
        # Wi-Fi still there: asked, and the same tunnel carries on.
        self.net, self.dials = WIFI, []
        asked.clear()
        app = app_mod.App()
        kept = Dialled(AT_WIFI)
        app.session = kept
        self.start(job=lambda a: a.device() and "read", app=app)
        self.assertEqual((self.ended()["error"], self.dials), ("", []))
        self.assertTrue(kept.alive)
        self.assertEqual(asked, [AT_WIFI])

    def test_the_hotspot_turned_on_beside_wifi_is_dialled_first(self):
        self.fails = {AT_WIFI: session.OpenError("hung up")}
        self.start()
        self.question(stage="failed")
        self.net = WIFI + HOTSPOT
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_WIFI, AT_HOTSPOT]))

    def test_the_backup_turned_on_under_the_popup(self):
        self.fails = {AT_WIFI: session.OpenError("hung up")}
        self.start()
        self.question(stage="failed")
        self.up = True
        self.assertEqual((self.ended()["error"], self.dials), ("", [AT_WIFI, REMOTE_AT]))

    def test_try_again_and_cancel(self):
        self.fails = {AT_WIFI: session.OpenError("hung up")}
        self.record = self.lockdown_only
        self.start()
        q = self.question(stage="failed")
        self.assertEqual((q["backup"], q["waiting"]), (False, app_mod.WAITING_OTHER),
                         "the loopback doesn't open with it on this iOS")
        self.assertTrue(self.app.answer(q["id"], app_mod.AGAIN))
        again = self.until(lambda s: s["question"] if s["question"] and s["question"]["id"] != q["id"] else None,
                           "the popup again")
        self.assertEqual(self.dials, [AT_WIFI, AT_WIFI])
        # The loopback coming on changes nothing for this file.
        self.up = True
        time.sleep(0.9)
        self.assertEqual(self.app.snapshot()["question"]["id"], again["id"])
        self.app.answer(again["id"], None)
        self.assertEqual(self.ended()["error"], "Cancelled.")

    def test_a_wifi_with_no_ipv4_address_leaves_the_backup(self):
        self.net = LO + EN0_V6
        self.start()
        q = self.question(stage="failed")
        self.assertTrue(q["backup"])
        self.up = True
        self.assertEqual((self.ended()["error"], self.dials), ("", [REMOTE_AT]))

    def test_nothing_to_answer_on_says_it(self):
        """`siboot refresh` without the page; a page's own load, in the log
        alone."""
        self.net = MOBILE
        app = self.start(quiet=True)
        self.assertIsNone(self.ended())
        self.assertTrue(any(session.NO_NETWORK in line for line in self.lines), self.lines)
        app.headless = True
        self.net, self.fails = WIFI, {AT_WIFI: session.OpenError("hung up")}
        self.start(app=app)
        self.assertEqual(self.ended()["error"], session.NOT_REACHED_BACKUP)
        self.record = self.lockdown_only
        self.start(app=app)
        self.assertEqual(self.ended()["error"], session.NOT_REACHED)

    def test_wireguard_on_mobile_data_is_no_backup(self):
        self.net, self.up = MOBILE + WIREGUARD, True
        self.start()
        self.question(stage="hotspot")
        self.app.cancel_task()
        self.ended()
        self.assertEqual(self.dials, [])

    def test_cancelling_the_hotspot_leaves_an_offer_without_it(self):
        # Direct first (Ann): cancelling the hotspot popup leaves the
        # backup, whose Mobile Data Mode offer then names Wi-Fi alone --
        # no hotspot button or tip sending the user back to it.
        self.net, self.up = MOBILE, True
        self.patch(session, "loopback_kind", lambda: session.LOCALDEVVPN)
        self.start()
        q = self.question(kind="mobile", stage="hotspot")
        self.app.answer(q["id"], None)
        q = self.question(kind="mobile", stage="offer")
        self.assertNotIn("Hotspot", q["tip"])
        self.assertEqual(q["other"], "Use Wi-Fi Instead")
        self.app.answer(q["id"], False)
        self.assertEqual((self.ended()["error"], self.dials), ("Cancelled.", []))
        # The hotspot is on and didn't do: Wi-Fi only.
        self.net, self.fails = MOBILE_HOTSPOT, {AT_HOTSPOT: session.OpenError("reset")}
        self.start()
        q = self.question(kind="mobile", stage="offer")
        self.assertEqual(q["other"], "Use Wi-Fi Instead")
        self.app.answer(q["id"], False)
        self.ended()

    # ------------------------------------------------------------ the page's look

    def test_reach(self):
        r = app_mod.reach_of
        self.assertEqual([r(True, False, False, True, True), r(True, True, False, True, True),
                          r(True, True, True, True, True), r(False, False, False, False, True),
                          r(False, False, False, True, True), r(False, False, True, False, True)],
                         ["direct", "failed", "backup", "network", "failed", "backup"])
        self.assertEqual([r(False, False, False, True, False), r(False, False, False, False, False),
                          r(False, False, True, True, False)], ["loopback", "network", "backup"])

    def test_the_page_asks_nothing_of_the_loopback_while_ready(self):
        asked = []
        verify.mark(self.record, verify.LOCKDOWN, verify.VERIFIED, UDID)
        self.patch(session, "vpn_up", lambda tries=2, quiet=False: asked.append(1) or False)
        self.app = app_mod.App()
        self.app.check_network()
        self.until(lambda s: s["device"]["reach"] == "direct", "the look")
        self.assertEqual((asked, self.app.snapshot()["device"]["vpn"]), ([], None))
        self.assertEqual(self.app.snapshot()["device"]["direct_via"], "wifi")
        # Cellular with the hotspot on: hotspot, never Wi-Fi (Ann).
        self.net = MOBILE_HOTSPOT
        self.app.check_network()
        self.until(lambda s: s["device"]["direct_via"] == "hotspot", "the hotspot look")
        self.net = WIFI
        self.app.check_network()
        self.until(lambda s: s["device"]["direct_via"] == "wifi", "back on Wi-Fi")
        # Its own steps are open: it's asked.
        self.app.check_network(backup=True)
        self.until(lambda s: s["device"]["vpn"] is False, "the loopback asked")
        self.assertEqual(self.app.snapshot()["device"]["reach"], "direct")
        self.net = LO
        self.app.check_network()
        self.until(lambda s: s["device"]["reach"] == "network", "off Wi-Fi")

    def test_the_light_watch_checks_only_when_the_list_moves(self):
        # Ann: 1.5-second interface-list watch on the status pages -- the
        # first look is the baseline, an unchanged list asks nothing, a
        # moved one runs the full check once.
        from siboot.pairing import netinfo
        self.app = app_mod.App()
        keys = iter([(("bridge100", True, "172.20.10.1", ""),)] * 2 + [()])
        self.patch(netinfo, "watch_key", lambda: next(keys))
        asked = []
        self.patch(self.app, "check_network", lambda backup=False: asked.append(backup))
        self.app.watch_network(backup=True)
        self.app.watch_network(backup=True)
        self.assertEqual(asked, [])
        self.app.watch_network(backup=True)
        self.assertEqual(asked, [True])

    def test_check_connection_dials_both_ways_and_says(self):
        """Ann: the check really verifies (StartSession), it doesn't just
        knock on 62078: verified is ready, no address is network, a network
        that proves nothing is still to verify, refused is not this iPhone."""
        self.app = app_mod.App()
        self.patch(session, "route", lambda: session.NO_VPN)
        self.patch(session, "verify_remote", lambda record: (verify.PENDING, ""))
        self.patch(session, "verify_lockdown", lambda record: (verify.VERIFIED, UDID))
        devmode_calls = []
        def fake_devmode(turn_on):
            devmode_calls.append(turn_on)
            with self.app.lock:
                self.app.i["device"]["devmode"] = True
            return "Developer Mode is already on."
        self.patch(app_mod.App, "developer_mode", lambda a, turn_on: fake_devmode(turn_on))
        got = self.app.check_connection()
        self.assertEqual(devmode_calls, [False])  # Ann: merged into the check
        self.assertEqual((got["direct"], got["loopback"], got["via"]), ("ready", "off", None))
        self.assertEqual(got["devmode"], True)
        self.assertNotIn("devmode_message", got)  # Ann: no toast sentence after the check
        self.app.check_connection()
        self.assertEqual(devmode_calls, [False])  # already on: remembered, not rechecked
        self.assertEqual(got["verification"][verify.LOCKDOWN], verify.VERIFIED)
        self.assertEqual(self.app.snapshot()["device"]["reach"], "direct")
        self.net = LO
        self.assertEqual(self.app.check_connection()["direct"], "network")
        self.net = WIFI
        verify.mark(self.record, verify.LOCKDOWN, verify.PENDING)
        self.patch(session, "verify_lockdown", lambda record: (verify.PENDING, ""))
        self.assertEqual(self.app.check_connection()["direct"], "pending")
        self.assertEqual(self.app.snapshot()["device"]["reach"], "verify")
        self.patch(session, "verify_lockdown", lambda record: (verify.REFUSED, ""))
        self.assertEqual(self.app.check_connection()["direct"], "refused")

    # ------------------------------------------------------------ an install

    def install(self):
        ipa = os.path.join(os.environ["SIBOOT_HOME"], "x.ipa")
        with open(ipa, "wb") as f:
            f.write(b"PK")
        self.on = []
        for owner, name, value in (
                (app_mod.App, "apple", lambda a, account=None: (None, gsa.Account())),
                (app_mod.App, "team", lambda a, apple: portal.Team("TEAM123456", "Test", "", True)),
                (app_mod.App, "sign_in_handoff", lambda a, apple, team, cert: None),
                (app_mod.App, "get_build", lambda a, build, c, ios: (ipa, None)),
                (install, "shared", lambda ctx: install.Shared(portal.DevCert(b"der", None, "SERIAL", "MID"), [])),
                (install, "sign", self.sign),
                (install, "install", lambda s, prepared, status: self.on.append(s.where)),
                (handoff, "hand_over", lambda *a: handoff.Handed())):
            self.patch(owner, name, value)
        install.save([])
        self.ipa = ipa
        self.app = app_mod.App()
        self.app.choose_build(catalog.SIDESTORE, catalog.STABLE)
        self.app.start_install()

    meanwhile = None        # what happens to the network while the app is signed

    def sign(self, ctx, sh, ipa, build, rec, kept=None, own=None):
        if self.meanwhile:
            self.meanwhile()
        return install.Prepared(
            ipa=ipa, source=ipa, bundle_id="com.SideStore.SideStore.TEAM123456", original_id="com.SideStore.SideStore",
            name="SideStore", version="0.6.2", build=catalog.SIDESTORE, expires=1900000000, cert_serial="SERIAL",
            info={}, executable="Payload/A.app/A", sidestore_executable=None)

    def finished(self):
        self.until(lambda s: not s["run"]["running"] and not self.app.busy(), "the install's end")
        return self.app.snapshot()["run"]

    def steps(self):
        return {x["key"]: x["state"] for x in self.app.snapshot()["run"]["steps"]}

    def test_an_install_with_no_vpn(self):
        self.install()
        run = self.finished()
        self.assertEqual((run["error"], [x["state"] for x in run["steps"]]), ("", ["done"] * 8))
        self.assertEqual((run["steps"][0]["title"], self.dials, self.on), ("Connect with no VPN", [AT_WIFI], [AT_WIFI]))
        self.assertNotIn("hotspot_steps", self.app.snapshot(), "no hotspot step in the steps")

    def test_an_install_waits_for_a_network(self):
        # Mobile data alone, automatic hotspot off: the hotspot is
        # asked for at Open the device link, not at Check the
        # connection (Ann: too early there), so the first two steps
        # finish and the popup waits under the third.
        self.net = MOBILE
        self.install()
        self.question(kind="mobile", stage="hotspot")
        self.assertEqual((self.steps()["network"], self.steps()["pair"],
                          self.steps()["connect"], self.steps()["download"]),
                         ("done", "done", "waiting", "pending"),
                         "nothing downloaded early: no VPN to switch")
        snap = self.app.snapshot()
        self.assertEqual(snap["run"]["steps"][0]["title"], "Connect with no VPN",
                         "step 1 says what its check found, during the run")
        self.assertNotIn("hotspot_steps", snap, "no hotspot step: the popup is the notice")
        self.net = MOBILE_HOTSPOT
        self.assertEqual(self.finished()["error"], "")

    def test_an_install_turns_the_hotspot_on_at_the_device_link(self):
        # Ann's case: mobile data alone, loopback off, automatic hotspot
        # on. The shortcut used to run the moment Install was tapped;
        # she moved it to Open the device link, the first step that
        # dials -- Check the connection and Get pairing file (a local
        # file) finish first, and step 1 no longer pops Connect Wi-Fi
        # in its way either.
        self.net, self.up = MOBILE, False
        settings = app_mod.state.settings
        self.patch(app_mod.state, "settings",
                   lambda: dict(settings(), auto_hotspot=True))
        opened, checked = [], []
        connection_first = app_mod.App.connection_first

        def first(app, record):
            snap = app.snapshot()
            checked.append(snap["run"]["steps"][0]["title"])
            connection_first(app, record)
            snap = app.snapshot()
            checked.append(snap["run"]["steps"][0]["title"])

        self.patch(app_mod.App, "connection_first", first)

        def shortcut(app, url):
            snap = app.snapshot()
            opened.append((url, {x["key"]: x["state"] for x in snap["run"]["steps"]}))
            self.net = MOBILE_HOTSPOT
            return True

        self.patch(app_mod.App, "open_app", shortcut)
        self.install()
        run = self.finished()
        self.assertEqual((run["error"], self.dials, self.on), ("", [AT_HOTSPOT], [AT_HOTSPOT]))
        self.assertEqual(len(opened), 1)
        self.assertIn("shortcuts://run-shortcut", opened[0][0])
        self.assertEqual((opened[0][1]["network"], opened[0][1]["pair"], opened[0][1]["connect"]),
                         ("done", "done", "active"),
                         "the hotspot opens at Open the device link, not before")
        self.assertNotIn("hotspot_steps", self.app.snapshot())
        self.assertIsNone(self.app.snapshot()["question"])
        self.assertEqual(checked, ["Check the connection", "Connect with no VPN"],
                         "no route title until step 1's check finds it")


    def test_an_install_on_mobile_data_updates_the_stale_header(self):
        # Ann's screenshot: Wi-Fi turned off, Install tapped, the header
        # still said Wi-Fi direct all through the run (it isn't refreshed
        # while a task runs). Step 1's check now updates it: hotspot
        # needed while the hotspot opens, hotspot direct once it dials.
        self.net, self.up = MOBILE, False
        settings = app_mod.state.settings
        self.patch(app_mod.state, "settings",
                   lambda: dict(settings(), auto_hotspot=True))
        opened = []

        def shortcut(app, url):
            d = app.snapshot()["device"]
            opened.append((d["reach"], d["direct_via"]))
            self.net = MOBILE_HOTSPOT
            return True

        self.patch(app_mod.App, "open_app", shortcut)
        start_install = app_mod.App.start_install

        def start(app, *a, **k):
            with app.lock:
                app.i["device"].update(reach="direct", direct_via="wifi")
            return start_install(app, *a, **k)

        self.patch(app_mod.App, "start_install", start)
        self.install()
        run = self.finished()
        self.assertEqual((run["error"], self.dials), ("", [AT_HOTSPOT]))
        self.assertEqual(opened, [("network", None)])
        d = self.app.snapshot()["device"]
        self.assertEqual((d["reach"], d["direct_via"]), ("direct", "hotspot"))

    def test_cancelling_an_install_while_the_hotspot_opens_freezes_the_steps(self):
        # Ann's video: two steps spinning, then Cancel -- and the
        # cancelled card showed four checkmarks
        # because the worker finished its dial behind the cancel and
        # marked the steps done. Cancelling freezes the steps: the
        # bridge appearing afterwards changes nothing on the card.
        self.net, self.up = MOBILE, False
        settings = app_mod.state.settings
        self.patch(app_mod.state, "settings",
                   lambda: dict(settings(), auto_hotspot=True))
        self.patch(app_mod.App, "open_app", lambda app, url: True)
        self.install()
        self.until(lambda s: {x["key"]: x["state"] for x in s["run"]["steps"]}["connect"] == "active",
                   "Open the device link, opening the hotspot")
        self.app.cancel_install()
        self.net = MOBILE_HOTSPOT      # the bridge arrives after Cancel
        run = self.finished()
        self.assertEqual(run["error"], "Install cancelled.")
        # The hotspot now opens at Open the device link, so the two
        # steps before it keep their checkmarks; nothing after the
        # cancel turns done behind the card.
        self.assertEqual([x["state"] for x in run["steps"]], ["done", "done"] + ["pending"] * 6)
        self.assertEqual(run["steps"][0]["title"], "Connect with no VPN",
                         "step 1 already said what it found before Cancel")
        self.assertNotIn("hotspot_steps", self.app.snapshot())
        self.assertEqual(self.dials, [])

    def test_an_installs_link_waits_too(self):
        self.fails = {AT_WIFI: session.OpenError("hung up")}
        self.install()
        q = self.question(stage="failed")
        self.assertEqual((self.steps()["network"], self.steps()["connect"]), ("done", "waiting"))
        self.app.answer(q["id"], None)
        run = self.finished()
        self.assertEqual((run["error"], self.steps()["connect"]), ("Install cancelled.", "pending"))

    def test_a_tunnel_lost_while_signing_is_opened_again(self):
        def lost():
            self.app.session.close()
            self.net = LO
        self.meanwhile = lost
        self.install()
        self.question(stage="network")
        self.assertEqual(self.steps()["install"], "waiting")
        self.net = OTHER_WIFI
        self.assertEqual((self.finished()["error"], self.dials, self.on), ("", [AT_WIFI, AT_OTHER], [AT_OTHER]))

    def test_no_pairing_file_yet_is_said_before_any_network(self):
        self.record, self.net = None, LO
        os.environ["SIBOOT_IOS"] = "26.1"
        self.install()
        run = self.finished()
        self.assertEqual((run["error"], run["guide"]), (app_mod.NEEDS_PAIRING_FILE % "26.1", app_mod.IMPORT_GUIDE))
        self.assertEqual((self.steps()["network"], self.steps()["pair"]), ("pending", "failed"))

    def test_a_refused_file_isnt_replaced_without_a_word(self):
        """From iOS 27 on siboot could pair the iPhone with itself, but that
        takes a VPN this file doesn't."""
        self.record = self.lockdown_only
        self.fails = {AT_WIFI: session.NotPaired()}
        self.patch(app_mod.App, "pair_now", lambda a: self.fail("paired by itself"))
        self.install()
        q = self.question(kind="pairing_refused")
        self.app.answer(q["id"], False)
        run = self.finished()
        self.assertEqual(run["error"], app_mod.NOT_THIS_IPHONE)
        self.assertEqual(self.steps()["sign"], "pending", "stopped before signing")


class Terminal(unittest.TestCase):
    """What siboot says in the window before its page opens."""

    def setUp(self):
        self.ios = os.environ.pop("SIBOOT_IOS", None)

    def tearDown(self):
        os.environ.pop("SIBOOT_IOS", None)
        if self.ios is not None:
            os.environ["SIBOOT_IOS"] = self.ios

    def test_the_checklist_by_ios(self):
        for ios, there, not_there in (("27.3", "2. Loopback: On, on Wi-Fi", "pairing file"),
                                      ("26.1", "2. Wi-Fi, and a pairing file", "Loopback")):
            os.environ["SIBOOT_IOS"] = ios
            lines = main.checklist()
            self.assertIn(there, lines)
            self.assertNotIn(not_there, "\n".join(lines))
            self.assertTrue(all(len(l) <= main.COLUMNS for l in lines), lines)

    def test_local_network_is_asked_for_where_it_is_used(self):
        """Before the first pairing, and with a file that connects to this
        iPhone's own address; not for a pairing the loopback carries."""
        os.environ["SIBOOT_IOS"] = "27.3"
        host = identity.HostIdentity.generate()
        own = identity.PairingRecord(host, identity.Peer(udid=UDID))
        lockdown_only = identity.PairingRecord(None, identity.Peer(udid=UDID), lockdown=KEYS.record(), imported="a.plist")
        for record, answers, asked, said in (
                (None, [True], 1, ""), (own, [], 0, ""), (lockdown_only, [None], 1, ""),
                (None, [False, True], 2, "Pairing needs it: tap Allow"),
                (lockdown_only, [False, False], 2, "Connecting to this iPhone needs it")):
            out, left = [], list(answers)
            with mock.patch.object(flow, "load_record", lambda r=record: r), \
                    mock.patch.object(flow, "ask_local_network", lambda: left.pop(0)), \
                    mock.patch.object(main, "say", lambda text="": out.append(text)), \
                    mock.patch.object(main, "read_line", lambda: ""):
                main.local_network_first()
            self.assertEqual(len(answers) - len(left), asked)
            text = " ".join(" ".join(out).split())
            self.assertEqual(bool(text), bool(said), text)
            self.assertIn(said, text)

    def test_the_question_goes_out(self):
        """To this iPhone's address on Wi-Fi, or its link-local one where the
        Wi-Fi runs IPv6 alone; with no network there's nobody to ask."""
        sent = []

        class Sock:
            def __init__(self, family, kind):
                self.family = family

            def sendto(self, data, to):
                sent.append((self.family, to))

            def close(self):
                pass

        with mock.patch.object(flow.socket, "socket", Sock), \
                mock.patch.object(netinfo.socket, "if_nametoindex", lambda name: 11), \
                mock.patch.object(netinfo, "route_address", lambda: None):
            for net, answer in ((WIFI, True), (MOBILE, None), (LO + EN0_V6, True)):
                with mock.patch.object(netinfo, "run_ifconfig", lambda net=net: (net, "test")):
                    self.assertIs(flow.ask_local_network(), answer)
        self.assertEqual([to[0].split(":")[0] for _, to in sent], ["192.168.1.20", "fe80"])
        self.assertEqual(sent[1][0], socket.AF_INET6)
        self.assertEqual(sent[1][1][3], 11, "on en0")


if __name__ == "__main__":
    unittest.main()
