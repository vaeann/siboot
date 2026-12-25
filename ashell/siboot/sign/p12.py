"""PKCS#12 (RFC 7292) for the certificate AltStore-family apps sign with:
SideStore and AltStore read `ALTCertificate.p12` from their bundle (with
`ALTCertificateID` in Info.plist naming the certificate) and open it with
the certificate's portal machine identifier as the password; without it they
ask Apple for a new certificate or to revoke one. The key bag uses PBES2
(PBKDF2-HMAC-SHA256, AES-256-CBC), the MAC HMAC-SHA256, as current OpenSSL
and Apple's Security framework write them (LiveContainer's OpenSSL 3 opens
it; the `cryptography` a-Shell ships would write 3DES/RC2, which it does
not). `open_p12` reads such a file back (Tools › Certificates › Import
certificate), and the older shapes too: SideInstaller's exports (3DES, SHA-1
MAC), and what OpenSSL 1.x and LibreSSL write by default (3DES key bag, RC2-40
certificate bag, SHA-1 MAC), which an AltSign build of SideStore kept and
SideStore still sends for it.

That archive's password isn't always the one SideStore sends with it:
AltSign's `ALTCertificate.p12Data()` writes it with the empty password, while
SideStore 0.5.x saved the certificate's machine identifier next to it, and
that is what SideStore 0.6.4 sends (SideInstaller #130). `open_p12_trying`
takes the passwords to fall back on; the MAC tells a wrong one."""

import hashlib
import hmac
import os

from .. import crypto, der

ITERATIONS = 2048
DATA = "1.2.840.113549.1.7.1"
ENCRYPTED_DATA = "1.2.840.113549.1.7.6"
KEY_BAG = "1.2.840.113549.1.12.10.1.1"
SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2"
CERT_BAG = "1.2.840.113549.1.12.10.1.3"
OLD_ENCRYPTION = ("此 .p12 使用 siboot V 无法打开的加密。请从 siboot V 或 SideInstaller 重新导出证书"
                  "（工具 › 证书 › 导出），再导入导出的文件。")
NOT_P12 = "不是 siboot V 能读取的 .p12 文件"


class P12Error(Exception):
    pass


class WrongPassword(P12Error):
    """The archive's MAC (or its padding, without one) refuses the password."""

    def __init__(self, message="密码错误。"):
        super().__init__(message)


# PKCS#12 PBE (RFC 7292 appendix C): key size, and RC2's effective bits or
# None for Triple-DES.
PKCS12_PBE = {
    "1.2.840.113549.1.12.1.3": (24, None),   # pbeWithSHAAnd3-KeyTripleDES-CBC
    "1.2.840.113549.1.12.1.4": (16, None),   # pbeWithSHAAnd2-KeyTripleDES-CBC
    "1.2.840.113549.1.12.1.5": (16, 128),    # pbeWithSHAAnd128BitRC2-CBC
    "1.2.840.113549.1.12.1.6": (5, 40),      # pbeWithSHAAnd40BitRC2-CBC
}
# MAC digests: hashlib name and the KDF's block size v.
MAC_DIGESTS = {
    "1.3.14.3.2.26": ("sha1", 64),
    "2.16.840.1.101.3.4.2.1": ("sha256", 64),
    "2.16.840.1.101.3.4.2.2": ("sha384", 128),
    "2.16.840.1.101.3.4.2.3": ("sha512", 128),
}


def _bmp(s):
    return s.encode("utf-16-be")


def pkcs12_kdf(password, salt, id, iterations, n, hash_name="sha256", v=64):
    """RFC 7292 appendix B.2 key derivation (SHA-256: u = 32, v = 64)."""
    return _kdf(_bmp(password) + b"\0\0", salt, id, iterations, n, hash_name, v)


def _kdf(secret, salt, id, iterations, n, hash_name, v=64):
    """B.2 on the password already encoded: BMP with two zero bytes at the
    end, or nothing at all for an absent one."""

    def fill(src):
        if not src:
            return b""
        size = v * ((len(src) + v - 1) // v)
        return (src * (size // len(src) + 1))[:size]

    i = bytearray(fill(salt) + fill(secret))
    out = b""
    while len(out) < n:
        a = hashlib.new(hash_name, bytes((id,)) * v + bytes(i)).digest()
        for _ in range(1, iterations):
            a = hashlib.new(hash_name, a).digest()
        b = int.from_bytes((a * (v // len(a) + 1))[:v], "big")
        for at in range(0, len(i), v):
            block = (int.from_bytes(i[at:at + v], "big") + b + 1) % (1 << (8 * v))
            i[at:at + v] = block.to_bytes(v, "big")
        out += a[:n - len(out)]
    return out


def _content_info_data(content):
    return der.seq(der.oid(DATA), der.ctx(0, der.octets(content)))


def _attributes(local_key_id, name):
    return der.set_of(der.seq(der.oid("1.2.840.113549.1.9.20"), der.set_of(der.tlv(0x1E, _bmp(name)))),
                      der.seq(der.oid("1.2.840.113549.1.9.21"), der.set_of(der.octets(local_key_id))))


def pkcs12(cert, key, password, name):
    """The certificate (DER) and its key as a .p12 protected by `password`."""
    attrs = _attributes(hashlib.sha1(cert).digest(), name)
    cert_bag = der.seq(der.oid(CERT_BAG),
                       der.ctx(0, der.seq(der.oid("1.2.840.113549.1.9.22.1"), der.ctx(0, der.octets(cert)))), attrs)
    salt, iv = os.urandom(16), os.urandom(16)
    aes_key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS, 32)
    sealed = crypto.aes_cbc(aes_key, iv, crypto.pkcs7_pad(crypto.rsa_to_der(key)), True)
    pbes2 = der.seq(der.oid("1.2.840.113549.1.5.13"), der.seq(
        der.seq(der.oid("1.2.840.113549.1.5.12"),
                der.seq(der.octets(salt), der.integer(ITERATIONS), der.seq(der.oid("1.2.840.113549.2.9"), der.null()))),
        der.seq(der.oid("2.16.840.1.101.3.4.1.42"), der.octets(iv))))
    key_bag = der.seq(der.oid(SHROUDED_KEY_BAG), der.ctx(0, der.seq(pbes2, der.octets(sealed))), attrs)
    auth_safe = der.seq(_content_info_data(der.seq(cert_bag)), _content_info_data(der.seq(key_bag)))
    mac_salt = os.urandom(16)
    mac_key = pkcs12_kdf(password, mac_salt, 3, ITERATIONS, 32)
    digest = hmac.new(mac_key, auth_safe, hashlib.sha256).digest()
    mac_data = der.seq(der.seq(der.seq(der.oid("2.16.840.1.101.3.4.2.1"), der.null()), der.octets(digest)),
                       der.octets(mac_salt), der.integer(ITERATIONS))
    return der.seq(der.integer(3), _content_info_data(auth_safe), mac_data)


def _is(t, dotted):
    return t.raw == der.oid(dotted)


def _parts(t):
    """The parts of a SEQUENCE (or of an explicit [n] wrapper)."""
    if t.tag & 0x20 == 0:
        raise P12Error(NOT_P12)
    return der.children(t.content)


def _first(content):
    return der.read(content)[0]


def _decrypt(alg, data, password, secret):
    """PBES2 (PBKDF2 with HMAC-SHA1 or -SHA256, AES-128/192/256-CBC), or
    PKCS#12 PBE (SHA-1, Triple-DES or RC2), keyed with `secret`, the
    password as the MAC took it."""
    alg = _parts(alg)
    pbe = next((v for oid, v in PKCS12_PBE.items() if alg and _is(alg[0], oid)), None)
    if pbe is not None:
        return _decrypt_pkcs12_pbe(alg, data, secret, *pbe)
    if len(alg) < 2 or not _is(alg[0], "1.2.840.113549.1.5.13"):
        raise P12Error(OLD_ENCRYPTION)
    scheme = _parts(alg[1])
    if len(scheme) < 2:
        raise P12Error(OLD_ENCRYPTION)
    kdf, enc = _parts(scheme[0]), _parts(scheme[1])
    if len(kdf) < 2 or not _is(kdf[0], "1.2.840.113549.1.5.12") or len(enc) < 2:
        raise P12Error(OLD_ENCRYPTION)
    params = _parts(kdf[1])
    if len(params) < 2 or params[0].tag != 0x04 or params[1].tag != 0x02 or len(params[1].content) > 4:
        raise P12Error(OLD_ENCRYPTION)
    salt, iterations = params[0].content, int.from_bytes(params[1].content, "big")
    if not 0 < iterations <= 1 << 24:
        raise P12Error(OLD_ENCRYPTION)
    prf = next((t for t in params if t.tag == 0x30), None)
    if prf is None:
        hash_name = "sha1"
    else:
        prf = _parts(prf)
        if prf and _is(prf[0], "1.2.840.113549.2.7"):
            hash_name = "sha1"
        elif prf and _is(prf[0], "1.2.840.113549.2.9"):
            hash_name = "sha256"
        else:
            raise P12Error(OLD_ENCRYPTION)
    size = next((n for oid, n in (("2.16.840.1.101.3.4.1.2", 16), ("2.16.840.1.101.3.4.1.22", 24),
                                  ("2.16.840.1.101.3.4.1.42", 32)) if _is(enc[0], oid)), None)
    if size is None or len(enc[1].content) != 16 or len(data) % 16:
        raise P12Error(OLD_ENCRYPTION)
    key = hashlib.pbkdf2_hmac(hash_name, password.encode(), salt, iterations, size)
    try:
        return crypto.pkcs7_unpad(crypto.aes_cbc(key, enc[1].content, data, False))
    except ValueError:
        raise WrongPassword()


def _decrypt_pkcs12_pbe(alg, data, secret, size, rc2_bits):
    if len(alg) < 2:
        raise P12Error(OLD_ENCRYPTION)
    params = _parts(alg[1])
    if len(params) < 2 or params[0].tag != 0x04 or params[1].tag != 0x02 or len(params[1].content) > 4:
        raise P12Error(OLD_ENCRYPTION)
    salt, iterations = params[0].content, int.from_bytes(params[1].content, "big")
    if not 0 < iterations <= 1 << 24 or not data or len(data) % 8:
        raise P12Error(OLD_ENCRYPTION)
    key = _kdf(secret, salt, 1, iterations, size, "sha1")
    iv = _kdf(secret, salt, 2, iterations, 8, "sha1")
    try:
        if rc2_bits is None:
            plain = crypto.des3_cbc_decrypt(key, iv, data)
        else:
            plain = crypto.rc2_cbc_decrypt(key, rc2_bits, iv, data)
        return crypto.pkcs7_unpad(plain, 8)
    except ValueError:
        raise WrongPassword()


def _secret(pfx, auth_safe, password):
    """The password encoded as the archive's MAC takes it: BMP with its two
    zero bytes, or, for an empty one, possibly nothing at all (as OpenSSL
    also tries). WrongPassword when the MAC refuses it; with no MAC, or one
    of a kind not known here, the padding tells a wrong one later."""
    candidates = [_bmp(password) + b"\0\0"] + ([b""] if password == "" else [])
    if len(pfx) < 3 or pfx[2].tag != 0x30:
        return candidates[0]
    mac = _parts(pfx[2])
    if len(mac) < 2 or mac[1].tag != 0x04:
        return candidates[0]
    digest_info = _parts(mac[0])
    if len(digest_info) < 2 or digest_info[1].tag != 0x04:
        return candidates[0]
    alg = _parts(digest_info[0])
    known = next((v for oid, v in MAC_DIGESTS.items() if alg and _is(alg[0], oid)), None)
    if known is None:
        return candidates[0]
    hash_name, v = known
    iterations = 1
    if len(mac) > 2 and mac[2].tag == 0x02 and len(mac[2].content) <= 4:
        iterations = int.from_bytes(mac[2].content, "big")
    if not 0 < iterations <= 1 << 24:
        raise P12Error(NOT_P12)
    expected = digest_info[1].content
    for secret in candidates:
        key = _kdf(secret, mac[1].content, 3, iterations, hashlib.new(hash_name).digest_size, hash_name, v)
        if hmac.compare_digest(hmac.new(key, auth_safe, hash_name).digest(), expected):
            return secret
    raise WrongPassword("密码错误：与 .p12 的 MAC 不匹配。")


def _data_content(info):
    """The content of a ContentInfo of type data: [0] { OCTET STRING }."""
    if len(info) >= 2 and _is(info[0], DATA) and info[1].tag == 0xA0:
        octets = _first(info[1].content)
        if octets.tag == 0x04:
            return octets.content
    raise P12Error(NOT_P12)


def open_p12(p12, password):
    """(certificate DER, RSA key) a .p12 holds: PBES2 encryption, as siboot,
    OpenSSL 3 and current Apple tools write it, PKCS#12's own Triple-DES and
    RC2, as OpenSSL 1.x and LibreSSL do, or none (SideSign's)."""
    try:
        return _open(p12, password)
    except ValueError as e:
        raise P12Error(NOT_P12) from e


def open_p12_trying(p12, passwords):
    """open_p12 with each password in turn until one opens it:
    (certificate DER, RSA key, the password that did). Only a wrong
    password moves on to the next; when every one is wrong, the first
    refusal is raised."""
    first = None
    for password in passwords:
        try:
            cert, key = open_p12(p12, password)
            return cert, key, password
        except WrongPassword as e:
            first = first or e
    raise first or WrongPassword()


def _open(p12, password):
    pfx = _parts(_first(p12))
    if len(pfx) < 2:
        raise P12Error(NOT_P12)
    auth_safe = _data_content(_parts(pfx[1]))
    secret = _secret(pfx, auth_safe, password)
    certs, keys = [], []
    for info in _parts(_first(auth_safe)):
        info = _parts(info)
        if info and _is(info[0], ENCRYPTED_DATA):
            # [0] { EncryptedData { version, { type, algorithm, [0] IMPLICIT content } } }
            if len(info) < 2:
                raise P12Error(OLD_ENCRYPTION)
            encrypted = _parts(_first(info[1].content))
            if len(encrypted) < 2:
                raise P12Error(OLD_ENCRYPTION)
            content = _parts(encrypted[1])
            if len(content) < 3 or content[2].tag != 0x80:
                raise P12Error(OLD_ENCRYPTION)
            bags = _decrypt(content[1], content[2].content, password, secret)
        else:
            bags = _data_content(info)
        for bag in _parts(_first(bags)):
            bag = _parts(bag)
            if len(bag) < 2:
                continue
            kind, value = bag[0], _first(bag[1].content)
            if _is(kind, CERT_BAG):
                cert = _parts(value)
                if len(cert) > 1:
                    certs.append(_first(cert[1].content).content)
            elif _is(kind, KEY_BAG):
                keys.append(value.raw)
            elif _is(kind, SHROUDED_KEY_BAG):
                shrouded = _parts(value)
                if len(shrouded) < 2:
                    raise P12Error(NOT_P12)
                keys.append(_decrypt(shrouded[0], shrouded[1].content, password, secret))
    if not keys:
        raise P12Error("此 .p12 中没有私钥。")
    try:
        key = crypto.rsa_from_der(keys[0])
        public = crypto.rsa_public_pkcs1(key)
    except Exception:
        raise WrongPassword("密码错误，或不是 RSA 密钥。")
    for c in certs:
        try:
            if public in der.cert_info(c).spki:
                return c, key
        except ValueError:
            pass
    raise P12Error("此 .p12 中没有与私钥对应的证书。")
