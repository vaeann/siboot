"""On-device macOS ADI (beta): fetch Apple's program, run it in our own
VM, mint anisette headers here instead of through a server.

Boundaries: fetch = download/cache, identity = disk, macho+vm =
execution, engine = the thin join. Nothing here copies another
project's code; Apple's program is downloaded by the phone at runtime
and never ships in the package.
"""

from . import engine, fetch, identity, macho, vm  # noqa: F401
