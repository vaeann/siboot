"""Takes out of each log line what nobody debugging needs and a shared log
shouldn't carry (SideInstaller's LogRedactor, for the lines siboot writes): a
link's query and sign-in, Apple IDs (the domain too: a masked local part and
‹域名› are all that stays), UDIDs, the names in a team or a certificate, the
client siboot claims to be at sign-in (the built-in machine, its system and
build, the AuthKit user agent, the serial number and the other device
fields: a log says current-mac / advertised / custom, never the values
themselves), and where this device sits: its LAN address (‹本机地址›), the
tunnel's two IPv6 ends and its port (‹隧道›), any other IPv6 address, and
the phone's model and iOS version (‹设备›). What a report needs stays:
hosts and paths, the claim, versions of siboot itself, states, error codes,
the team ID, interface names, counts (the RSD service count among them),
and 10.7.0.1, the loopback tunnel's fixed address, which is everyone's.

Links go first: `pass@host` would be read as an address, and half the
password kept."""

import re


def mask_apple_id(text):
    """`a***z@‹域名›` (the domain goes too: it can name the owner as surely
    as the local part), an already masked local part as it stands, or a
    phone number's last two digits."""
    local, at, domain = text.strip().rpartition("@")
    if not at:
        digits = re.sub(r"\D", "", text)
        return "•••" + digits[-2:] if len(digits) > 2 else "•••"
    if "*" in local:
        return "%s@‹域名›" % local
    return "%s***%s@‹域名›" % (local[:1], local[-1:] if len(local) > 2 else "")


def masked_email(text):
    """An Apple ID as shown on the page: `ab****@gmail.com`, one star per
    character hidden."""
    local, at, domain = text.strip().rpartition("@")
    if at:
        return "%s%s@%s" % (local[:2], "*" * max(len(local) - 2, 0), domain)
    text = text.strip()
    return text[:2] + "*" * max(len(text) - 2, 0)


def masked_team(text):
    """A team ID as shown on the page: its middle four starred
    (`ABC****XYZ` for the usual ten)."""
    text = str(text or "").strip()
    if len(text) <= 4:
        return "*" * len(text)
    start = (len(text) - 4) // 2
    return text[:start] + "****" + text[start + 4:]


def mask_udid(udid):
    """The chip's prefix (`00008120-`) and the last four: two logs can still
    be matched to one device."""
    head, dash, tail = udid.partition("-")
    return "%s-…%s" % (head, tail[-4:]) if dash and len(head) == 8 else "…" + udid[-4:]


def _without_query(rest):
    """A link's query or fragment with a marker in place of what it carried.
    Punctuation after it is the sentence's."""
    carried = rest.rstrip(".,;:!?)]}…'>`")
    return carried[0] + "‹redacted›" + rest[len(carried):] if len(carried) > 1 else rest


def _link(m):
    return m[1] + m[3] + m[4] + _without_query(m[5] or "")


RULES = (
    # The claimed client, however a line came to carry it: the client info
    # whole (`<machine> <Mac OS X;version;build> <com.apple.AuthKit…>`), a
    # piece of it on its own, the user agent that goes with it, and the
    # device fields set by hand or made up (serial number, device and local
    # user IDs, routing info) when a line names them. The claim itself
    # (current-mac / advertised / custom) is a word, not a value, and stays.
    (re.compile(r"(?:<[^<>\n]{1,60}>\s*)?<[^<>\n]*(?:Mac OS X|macOS|Android|Windows)[^<>\n]*>"
                r"(?:\s*<[^<>\n]*(?:AuthKit|akd)[^<>\n]*>)?"), lambda m: "‹client›"),
    (re.compile(r"<[^<>\n]*(?:AuthKit|com\.apple\.akd)[^<>\n]*>"), lambda m: "‹client›"),
    (re.compile(r"\bAuthKit/[\d.]+(?:\s*\([^)\n]*\))+|\bakd/[\d.]+(?:\s+CFNetwork/[\d.]+)?"),
     lambda m: "‹client›"),
    (re.compile(r"\b(?:MacBookPro|MacBookAir|MacBook|iMacPro|iMac|Macmini|MacPro)\d+,\d+\b"),
     lambda m: "‹model›"),
    (re.compile(r"\b(X-Mme-Client-Info|client_?info|clientInfo|X-Mme-Device-Id|custom_?device_?id|"
                r"customDeviceID|X-Apple-I-MD-LU|custom_?local_?user_?id|customLocalUserID|"
                r"X-Apple-I-MD-RINFO|custom_?routing_?info|customRoutingInfo|"
                r"X-Apple-I-SRL-NO|custom_?serial_?number|customSerialNumber|serial_?number)"
                r"(\s*[:=]\s*)[^\s,;)\]}'\"]+"),
     lambda m: m[1] + m[2] + "‹client›"),
    (re.compile(r"\b(User-Agent|user_?agent|userAgent|X-Xcode-Version|custom_?xcode_?version|"
                r"customXcodeVersion)(\s*[:=]\s*)[^\n,;]+"),
     lambda m: m[1] + m[2] + "‹client›"),
    (re.compile(r"\bC02\d{9}\b"), lambda m: "‹serial›"),
    # Where this device sits. The tunnel line whole first (both IPv6 ends
    # and the RSD port go, the MTU stays), then any IPv6 address a line
    # carries on its own, then a LAN IPv4 address (private, link-local and
    # carrier-grade ranges; 10.7.0.1 is the loopback tunnel's fixed
    # address, the same for everyone, and stays, as does a public address,
    # which is a server's). The interface name (en0, bridge100) stays: it
    # says which way the connection went, not whose network it is.
    (re.compile(r"\btunnel [0-9A-Fa-f:]+(?:%[\w.-]+)? -> [0-9A-Fa-f:]+(?:%[\w.-]+)?"
                r", RSD port \d+"), lambda m: "tunnel ‹隧道›"),
    (re.compile(r"\bRSD port \d+\b"), lambda m: "RSD port ‹端口›"),
    # Five groups or more, or a `::`: three groups is a time of day.
    (re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){4,7}[0-9A-Fa-f]{1,4}(?:%[\w.-]+)?"
                r"(?![0-9A-Fa-f:])"
                r"|(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:)+:(?:[0-9A-Fa-f]{1,4}"
                r"(?::[0-9A-Fa-f]{1,4})*)?(?:%[\w.-]+)?"
                r"|(?<![0-9A-Fa-f:])::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})+"
                r"|ffff:\d{1,3}(?:\.\d{1,3}){3})"), lambda m: "‹地址›"),
    (re.compile(r"\b(?:192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254"
                r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d{1,3}\.\d{1,3}\b"
                r"|\b10\.(?!7\.0\.1\b)\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
     lambda m: "‹本机地址›"),
    # The phone itself: its model (with the iOS version the starting line
    # pairs it with) and an iOS version with a minor number, which is a
    # device's own. A bare major version ("from iOS 27 on") is a capability
    # line, not a device, and stays; so does siboot V's own version.
    (re.compile(r"\b(?:iPhone|iPad|iPod)\d+,\d+(?:, iOS \d+(?:\.\d+){1,2})?\b"),
     lambda m: "‹设备›"),
    (re.compile(r"\b(iOS|iPadOS) \d+\.\d+(?:\.\d+)?\b"), lambda m: m[1] + " ‹版本›"),
    # Links: a private or signed one carries its secret in the query, whatever the parameter is called, and a server's
    # sign-in can sit before the host.
    (re.compile(r"\b([A-Za-z][A-Za-z0-9+.-]{0,31}://)([^\s/?#\"<>]*@)?([^\s/?#@\"'<>]*)([^\s?#\"'<>]*)([?#][^\s\"]*)?"), _link),
    # A query with no such link before it: no scheme, or a space in its path.
    (re.compile(r"(?<=[^\s?#\"])\?[^\s\"=&?#]{1,64}=[^\s\"]*"), lambda m: _without_query(m[0])),
    (re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}\b"), lambda m: mask_udid(m[0])),
    (re.compile(r"[A-Za-z0-9._%+*-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), lambda m: mask_apple_id(m[0])),
    # A personal team and a certificate are named after their owner. The team ID stays: bundle identifiers carry it.
    (re.compile(r"\b(team:? )[^\n]+ (\([A-Z0-9]{10}\))"), lambda m: m[1] + "‹name› " + m[2]),
    (re.compile(r"\b((?:Apple|iPhone|Mac) (?:Develop\w+|Distribution): )[^\n(]+( \()"), lambda m: m[1] + "‹name›" + m[2]),
    # A whole file in base64 (an export once reached the log entire): no
    # debugging needs a run this long, and a shared log mustn't carry it.
    (re.compile(r"[A-Za-z0-9+/]{200,}={0,2}"), lambda m: "‹removed›"),
)


def redact(text):
    for pattern, put in RULES:
        text = pattern.sub(put, text)
    return text
