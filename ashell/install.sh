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
SHA256=c792dd65899a3dfd18f0f7ff9c305e5ace1250cfe193006ab0b456a69e2935aa
VERSION="2.6.0(21)"
BRANCH=beta
BETA_PUSH=3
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
  # It says nothing itself, only leaves a status word (empty, mismatch,
  # or installed and the version): a-Shell's printf mangles the Chinese
  # it is handed, UTF-8 and \u escapes alike, so check.py printed
  # mojibake on an iPhone (2026-12-30, again 2027-01-01). The shell
  # below says the Chinese with echo, whose bytes arrive intact.
  printf '%s\n' \
    'import hashlib' \
    'import sys' \
    '' \
    'path, want, done, status = sys.argv[1:5]' \
    'try:' \
    '    with open(path, "rb") as f:' \
    '        data = f.read()' \
    'except OSError:' \
    '    data = b""' \
    'if not data:' \
    '    result = "empty"' \
    'elif hashlib.sha256(data).hexdigest() != want:' \
    '    result = "mismatch"' \
    'else:' \
    '    for name in [m for m in sys.modules if m == "siboot" or m.startswith("siboot.")]:' \
    '        del sys.modules[name]' \
    '    sys.path.insert(0, path)' \
    '    from siboot import update' \
    '    version = update.place(path, want)' \
    '    with open(done, "w") as f:' \
    '        f.write(version)' \
    '    result = "installed " + version' \
    'with open(status, "w") as f:' \
    '    f.write(result + "\n")' \
    > "$WORK/check.py"
  echo "正在下载 siboot V $VERSION…"
  # Each copy is checked, and the next host tried, by what check.py leaves
  # (the done file), not by exit statuses; its status word is said here.
  for base in $BASES; do
    if [ ! -f "$WORK/done" ]; then
      rm -f "$WORK/siboot.zip" "$WORK/status"
      curl -fsSL --connect-timeout 20 -o "$WORK/siboot.zip" "$base/$FILE"
      python3 "$WORK/check.py" "$WORK/siboot.zip" "$SHA256" "$WORK/done" "$WORK/status"
      result=""
      version=""
      if [ -f "$WORK/status" ]; then
        read result version < "$WORK/status"
      fi
      host=${base#*://}
      host=${host%%/*}
      case "$result" in
        empty) echo "$host 没有响应，换下一个。" ;;
        mismatch) echo "$host 上的包和这条安装命令带的版本对不上。" ;;
        installed) echo "siboot V $version 已安装。" ;;
      esac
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
