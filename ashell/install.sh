#!/bin/sh
# siboot V for a-Shell or a-Shell mini (App Store). Paste into either and press Return:
#   curl -fsSL https://raw.githubusercontent.com/vaeann/siboot/beta/ashell/install.sh | sh
# It installs siboot and opens it. BRANCH below is where it downloads from.
#
# Puts siboot V (ashell/bin/siboot.zip, checked against SHA256 below) in
# Documents/.siboot/app and the sibootv command in Documents/bin, where
# a-Shell looks for commands. Run it again to update; `sibootv update` and
# About › Check for updates do the same from siboot.
#
# a-Shell's sh without -c is dash, so a piped script runs as it is. No exit
# (it could close a-Shell's window), no cd (the terminal would stay where it
# went), no python3 -c (a-Shell joins and splits a command's arguments
# again). siboot is started on the last line, once dash has read the whole
# script: its input is this pipe's end then (or the terminal), and it needs
# none (its page does everything). Where raw.githubusercontent.com is blocked,
# the same file comes from jsDelivr; every copy is checked against SHA256 by
# the Python below, before anything in it runs. SIBOOT_NO_START=1 installs
# without starting it.
#
# a-Shell and a-Shell mini name themselves in TERM_PROGRAM, as siboot reads it
# (siboot/ashell.py). Pasted anywhere else (Open Minis, a computer), the line
# installs nothing and says where siboot runs (as BariStore 1.3.0's does).
SHA256=07d7e21807f5b223ac104122acf905fa4be0923c8c0c65326e43eaf7ca2fed7c
VERSION="2.6.0(20)"
BRANCH=beta
BETA_PUSH=30
FILE=ashell/bin/siboot.zip
BASES="${SIBOOT_BASE:-https://raw.githubusercontent.com/vaeann/siboot/$BRANCH https://cdn.jsdelivr.net/gh/vaeann/siboot@$BRANCH https://fastly.jsdelivr.net/gh/vaeann/siboot@$BRANCH https://gcore.jsdelivr.net/gh/vaeann/siboot@$BRANCH https://fastgit.cc/https://raw.githubusercontent.com/vaeann/siboot/$BRANCH https://gh-proxy.com/https://raw.githubusercontent.com/vaeann/siboot/$BRANCH}"

DOCS="$HOME/Documents"
WORK="$DOCS/.siboot/install"
ok=1
installed=0
if [ "$TERM_PROGRAM" != "a-Shell" ]; then
  echo "siboot V 在 a-Shell 或 a-Shell mini 里运行，App Store"
  echo "免费下载。打开其中一个，把这行粘贴进去："
  echo "  curl -fsSL https://raw.githubusercontent.com/vaeann/siboot/beta/ashell/install.sh | sh"
  ok=0
fi
if [ "$ok" = 1 ]; then
  rm -rf "$WORK"
  if ! mkdir -p "$WORK" "$DOCS/bin" 2>/dev/null; then
    echo "siboot V 无法写入 $DOCS。"
    ok=0
  fi
fi
if [ "$ok" = 1 ]; then
  # check.py: the SHA-256 checked, then the build put in place (siboot's
  # modules an earlier run left loaded in a-Shell's Python let go first).
  # Written with dash's own printf: a heredoc fed to cat, an a-Shell
  # command, read the terminal instead, and the line hung (2026-12-01).
  # Its Chinese is \u escapes, ASCII only: a-Shell's printf mangles the
  # UTF-8 bytes it is handed (echo's are fine), and check.py printed
  # mojibake on an iPhone (2026-12-30).
  printf '%s\n' \
    'import hashlib' \
    'import sys' \
    '' \
    'path, want, done, base = sys.argv[1:5]' \
    'host = base.split("://")[-1].split("/")[0]' \
    'try:' \
    '    with open(path, "rb") as f:' \
    '        data = f.read()' \
    'except OSError:' \
    '    data = b""' \
    'if not data:' \
    '    print("%s \u6ca1\u6709\u54cd\u5e94\uff0c\u6362\u4e0b\u4e00\u4e2a\u3002" % host)' \
    'elif hashlib.sha256(data).hexdigest() != want:' \
    '    print("%s \u4e0a\u7684\u5305\u548c\u8fd9\u6761\u5b89\u88c5\u547d\u4ee4\u5e26\u7684\u7248\u672c\u5bf9\u4e0d\u4e0a\u3002" % host)' \
    'else:' \
    '    for name in [m for m in sys.modules if m == "siboot" or m.startswith("siboot.")]:' \
    '        del sys.modules[name]' \
    '    sys.path.insert(0, path)' \
    '    from siboot import update' \
    '    version = update.place(path, want)' \
    '    with open(done, "w") as f:' \
    '        f.write(version)' \
    '    print("siboot V %s \u5df2\u5b89\u88c5\u3002" % version)' \
    > "$WORK/check.py"
  echo "正在下载 siboot V $VERSION…"
  # Each copy is checked, and the next host tried, by what check.py leaves
  # (the done file), not by exit statuses.
  for base in $BASES; do
    if [ ! -f "$WORK/done" ]; then
      rm -f "$WORK/siboot.zip"
      curl -fsSL --connect-timeout 20 -o "$WORK/siboot.zip" "$base/$FILE"
      python3 "$WORK/check.py" "$WORK/siboot.zip" "$SHA256" "$WORK/done" "$base"
    fi
  done
  if [ -f "$WORK/done" ]; then
    installed=1
    echo "下次直接输入 sibootv。"
    echo ""
  else
    echo "siboot V 下载失败。检查网络连接，"
    echo "刚更新的话等几分钟，"
    echo "再粘贴一次这行。"
  fi
  rm -rf "$WORK"
fi
if [ "$installed" = 1 ] && [ -z "$SIBOOT_NO_START" ]; then
  python3 "$DOCS/bin/sibootv"
fi
