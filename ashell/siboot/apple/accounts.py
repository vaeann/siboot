"""The Apple IDs siboot keeps (SideInstaller's AccountStore): what each
sign-in left, never a password.

The first one's files are in siboot's own folder, where they were when there
was only one. Each further one has a folder of its own, which starts with a
copy of the signing key and the anisette identities siboot has, so a
certificate made from that key earlier is found again. From then on they're
its own: another certificate taken over for one Apple ID, or an identity Apple
refuses for it, changes nothing for the others, whose tokens belong to the
identity they were made with.

One is in use: installs and the tools sign in with it. A refresh takes the one
whose team signed the app."""

import hashlib
import os

from .. import state
from .gsa import Account

SIGN_IN = ("account.plist", "team", "anisette-server")


def saved():
    """Every saved Apple ID, the one in siboot's own folder first."""
    try:
        folders = sorted(os.listdir(state.path("accounts")))
    except OSError:
        folders = []
    return [a for a in map(Account.load, [""] + [os.path.join("accounts", f) for f in folders]) if a]


def find(email):
    email = email.strip().lower()
    return next((a for a in saved() if a.email.lower() == email), None)


def in_use():
    """The Apple ID installs sign in with: the one picked, else the first."""
    return find(state.settings()["apple_id"]) or next(iter(saved()), None)


def use(email):
    state.save_settings({"apple_id": email})


def home_for(email):
    """The folder a sign-in as `email` is kept in, made when it has none."""
    known = find(email)
    if known is not None:
        return known.home
    home = os.path.join("accounts", hashlib.sha256(email.strip().lower().encode()).hexdigest()[:16])
    if os.path.isdir(state.path(home)):
        return home             # signed out earlier: its key and identities are there still
    if Account.load() is None:
        return ""
    for name in os.listdir(state.home()):
        if name in ("signing-key.der", "anisette-server") or (name.startswith("anisette-") and name.endswith(".plist")):
            with open(state.path(name), "rb") as f:
                state.write_private(state.path(os.path.join(home, name)), f.read())
    return home


def forget(home):
    """Signs the Apple ID in `home` out. Its key and identities stay: signed
    in again, it goes on with the certificate it has."""
    account = Account.load(home)
    for name in SIGN_IN:
        try:
            os.remove(state.path(os.path.join(home, name)))
        except OSError:
            pass
    try:
        names = os.listdir(state.path(home) if home else state.home())
    except OSError:
        names = []
    for name in names:                  # the portal's cached lists, the quota record
        if (name.startswith("portal-cache-") or name.startswith("app-id-quota-")) and name.endswith(".json"):
            try:
                os.remove(state.path(os.path.join(home, name)))
            except OSError:
                pass
    if account is not None and state.settings()["apple_id"] == account.email:
        use("")
