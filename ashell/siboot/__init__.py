"""siboot V for a-Shell: SideInstaller, from a terminal. It installs
SideInstaller, SideStore, LiveContainer + SideStore, Madeira, AltStore or any
IPA onto the iPhone it runs on, signed with your Apple Account, with no
computer, and has SideInstaller's tools. Python 3 as a-Shell has it, on
BariStore's a-Shell engine (MIT; THIRD_PARTY_NOTICES.md)."""

VERSION = "2.6.0(21)"

# Where siboot is published: install.sh and `siboot update` read
# ashell/install.sh and ashell/bin/siboot.zip from this branch. A version in
# the works has its own, here and in install.sh; a release is on main.
REPOSITORY = "vaeann/siboot"
BRANCH = "beta"

# Which push to the beta branch this build is (Ann, 2026-12-30), written by
# `build.py --channel beta N out` so the banner and the badge can say
# 内测版 N and an old beta is told from a new one. 0 on main.
BETA_PUSH = 16

# The site a beta build is out on, which `build.py --beta` writes here: siboot
# updates from it, and the SideInstaller it installs is the beta there. Empty
# in every other build.
BETA = ""
