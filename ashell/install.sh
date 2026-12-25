#!/bin/sh
# siboot V 简体中文版（vaeann 维护的非官方 Fork，V 取自 vaeann；原作 FrizzleM 的 siboot），适用于 a-Shell 或 a-Shell mini。
# 粘贴到任一终端并按回车：
#   curl -fsSL https://raw.githubusercontent.com/vaeann/siboot/main/ashell/install.sh | sh
# It installs siboot and opens it. BRANCH below is where it downloads from.
#
# Puts siboot (ashell/bin/siboot.zip, checked against SHA256 below) in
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
SHA256=bc368b141d8211f6fd1a490477ee4f811cc8116570bf4abeef65be884fd77377
VERSION="2.4.0(15)"
BRANCH=main
FILE=ashell/bin/siboot.zip
BASES="${SIBOOT_BASE:-https://raw.githubusercontent.com/vaeann/siboot/$BRANCH https://cdn.jsdelivr.net/gh/vaeann/siboot@$BRANCH https://fastly.jsdelivr.net/gh/vaeann/siboot@$BRANCH https://gcore.jsdelivr.net/gh/vaeann/siboot@$BRANCH}"

DOCS="$HOME/Documents"
WORK="$DOCS/.siboot/install"
ok=1
installed=0
if [ "$TERM_PROGRAM" != "a-Shell" ]; then
  echo "siboot V 在 a-Shell 或 a-Shell mini 中运行，两者都可在"
  echo "App Store 免费下载。打开其中一个，把这行粘贴进去："
  echo "  curl -fsSL https://raw.githubusercontent.com/vaeann/siboot/main/ashell/install.sh | sh"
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
    '    print("%s 没有回应，正在尝试下一个。" % host)' \
    'elif hashlib.sha256(data).hexdigest() != want:' \
    '    print("%s 上的副本不是这条安装命令所带的版本。" % host)' \
    'else:' \
    '    for name in [m for m in sys.modules if m == "siboot" or m.startswith("siboot.")]:' \
    '        del sys.modules[name]' \
    '    sys.path.insert(0, path)' \
    '    from siboot import update' \
    '    version = update.place(path, want)' \
    '    with open(done, "w") as f:' \
    '        f.write(version)' \
    '    print("siboot V %s 已安装。" % version)' \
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
    echo "下次直接输入 sibootv 即可。"
    echo ""
  else
    echo "无法下载 siboot V。请检查网络"
    echo "连接；更新后请等几分钟，"
    echo "再重新粘贴这行命令。"
  fi
  rm -rf "$WORK"
fi
if [ "$installed" = 1 ] && [ -z "$SIBOOT_NO_START" ]; then
  python3 "$DOCS/bin/sibootv"
fi
