#!/usr/bin/env python3
"""The `siboot` command. The install line and `siboot update` write this file
to ~/Documents/bin/siboot (a-Shell looks for commands in ~/Documents/bin and
runs a file that starts with `#!` through the interpreter it names); it runs
the build ~/Documents/.siboot/app/current names, a zip Python imports the
`siboot` package from."""

import os
import sys

APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".siboot", "app")


def build():
    """The installed build's zip, or "" when there's none."""
    try:
        with open(os.path.join(APP, "current"), encoding="utf-8") as f:
            name = f.read().strip()
    except OSError:
        return ""
    path = os.path.join(APP, name)
    return path if name.startswith("siboot-") and os.path.isfile(path) else ""


if not build():
    print("siboot V 没有完整安装。请重新粘贴它的安装命令：")
    print("curl -fsSL https://raw.githubusercontent.com/vaeann/siboot/main/ashell/install.sh | sh")
    sys.exit(1)
sys.path.insert(0, build())
from siboot import launcher  # noqa: E402

sys.exit(launcher.run(sys.argv[1:], build))
