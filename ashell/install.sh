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
SHA256=8e667469a0fcc4643c4c8216d12ed394547562b5a3761f97428c25f7fa24c80d
SIZE=1402126
SIZE_MB=1.4
VERSION="2.6.0(21)"
BRANCH=beta
BETA_PUSH=13
FILE=ashell/bin/siboot.zip
BASES="${SIBOOT_BASE:-https://raw.githubusercontent.com/vaeann/siboot/$BRANCH https://cdn.jsdelivr.net/gh/vaeann/siboot@$BRANCH https://fastly.jsdelivr.net/gh/vaeann/siboot@$BRANCH https://gcore.jsdelivr.net/gh/vaeann/siboot@$BRANCH https://fastgit.cc/https://raw.githubusercontent.com/vaeann/siboot/$BRANCH https://gh-proxy.com/https://raw.githubusercontent.com/vaeann/siboot/$BRANCH}"

DOCS="$HOME/Documents"
WORK="$DOCS/.siboot/install"
ok=1
installed=0
# The clean terminal lines Ann picked (2027-01-01): title, one line per
# step, no per-host lines. No Chinese after a variable in any line said
# here: that printed as mojibake on her iPhone (2027-01-01), so a version
# or a path rides as printf's argument or on a line of its own.
if [ "$BETA_PUSH" != 0 ]; then
  printf '\033[1msiboot V\033[0m %s ' "$VERSION"
  printf '\033[1;38;5;211m内测版\033[0m %s\n' "$BETA_PUSH"
else
  printf '\033[1msiboot V\033[0m %s\n' "$VERSION"
fi
printf '\033[38;5;211m━━━━━━━━━━━━━━━━━━━━━━━━\033[0m\n'
if [ "$TERM_PROGRAM" != "a-Shell" ]; then
  echo "siboot V 在 a-Shell 或 a-Shell mini 里运行，App Store"
  echo "免费下载。打开其中一个，把这行粘贴进去："
  echo "  curl -fsSL https://raw.githubusercontent.com/vaeann/siboot/beta/ashell/install.sh | sh"
  ok=0
fi
if [ "$ok" = 1 ]; then
  rm -rf "$WORK"
  if ! mkdir -p "$WORK" "$DOCS/bin" 2>/dev/null; then
    printf '\033[31m×\033[0m \033[1m无法写入\033[0m\n'
    echo "$DOCS"
    ok=0
  fi
fi
if [ "$ok" = 1 ]; then
  # check.py: the SHA-256 checked, then the build put in place (siboot's
  # modules an earlier run left loaded in a-Shell's Python let go first).
  # Written with dash's own printf: a heredoc fed to cat, an a-Shell
  # command, read the terminal instead, and the line hung (2026-12-01).
  # It says nothing itself: Chinese said from here printed as mojibake
  # on an iPhone (2026-12-30, again 2027-01-01), so the shell below
  # says each step, and a copy that does not check out is passed over
  # in silence for the next host.
  printf '%s\n' \
    'import hashlib' \
    'import sys' \
    '' \
    'path, want, done = sys.argv[1:4]' \
    'try:' \
    '    with open(path, "rb") as f:' \
    '        data = f.read()' \
    'except OSError:' \
    '    data = b""' \
    'if data and hashlib.sha256(data).hexdigest() == want:' \
    '    for name in [m for m in sys.modules if m == "siboot" or m.startswith("siboot.")]:' \
    '        del sys.modules[name]' \
    '    sys.path.insert(0, path)' \
    '    from siboot import update' \
    '    version = update.place(path, want)' \
    '    with open(done, "w") as f:' \
    '        f.write(version)' \
    > "$WORK/check.py"
  # dl.py: curl's download piped through it to the file, the two
  # progress lines redrawn in place as the bytes arrive (Ann,
  # 2027-01-02): the size on the words' line, the bar under it. The
  # shell says the words and the empty bar; dl.py rewrites the bar
  # line, steps up to rewrite the size alone (11 columns in, past
  # the arrow, a space, the four words and a space), and steps back
  # down, so no line is added and no Chinese rides after a variable.
  # SIZE is the build's size, put here by build.py with the SHA-256;
  # a stale copy of another size stops at 99% or fills the bar and
  # is passed over by check.py, and the next host's lines start
  # again over them.
  printf '%s\n' \
    'import sys' \
    '' \
    'path, total = sys.argv[1], int(sys.argv[2]) or 1' \
    'full, empty = chr(0x2588), chr(0x2591)' \
    '' \
    'def bar(pct, got):' \
    '    n = pct * 10 // 100' \
    '    line = " [" + full * n + empty * (10 - n) + "] %3d%%" % pct' \
    '    size = "%.1f / %.1f MB" % (got / 1000000, total / 1000000)' \
    '    sys.stdout.write("\r" + line + "\033[1A\r\033[11C" + size + "\033[1B\r")' \
    '    sys.stdout.flush()' \
    '' \
    'got = shown = 0' \
    'bar(0, 0)' \
    'with open(path, "wb") as f:' \
    '    while True:' \
    '        piece = sys.stdin.buffer.read(65536)' \
    '        if not piece:' \
    '            break' \
    '        f.write(piece)' \
    '        got += len(piece)' \
    '        pct = min(99, got * 100 // total)' \
    '        if pct != shown:' \
    '            shown = pct' \
    '            bar(pct, got)' \
    'if got >= total:' \
    '    bar(100, got)' \
    > "$WORK/dl.py"
  printf '\033[36m↓\033[0m 正在下载 0.0 / %s MB\n [░░░░░░░░░░]   0%%' "$SIZE_MB"
  # Each copy is checked, and the next host tried, by what check.py leaves
  # (the done file), not by exit statuses.
  for base in $BASES; do
    if [ ! -f "$WORK/done" ]; then
      rm -f "$WORK/siboot.zip"
      curl -fsSL --connect-timeout 20 "$base/$FILE" | python3 "$WORK/dl.py" "$WORK/siboot.zip" "$SIZE"
      python3 "$WORK/check.py" "$WORK/siboot.zip" "$SHA256" "$WORK/done"
    fi
  done
  printf '\n'
  if [ -f "$WORK/done" ]; then
    installed=1
    printf '\033[32m✓\033[0m \033[1m安装完成\033[0m\n'
    printf '\033[2m下次输入\033[0m \033[1msibootv\033[0m \033[2m打开\033[0m\n'
  else
    printf '\033[31m×\033[0m \033[1m下载失败\033[0m\n'
    echo "检查网络，刚更新等几分钟"
    echo "再粘贴一次安装命令"
  fi
  rm -rf "$WORK"
fi
if [ "$installed" = 1 ] && [ -z "$SIBOOT_NO_START" ]; then
  # The title above is the banner: siboot itself does not say it again.
  SIBOOT_FROM_INSTALL=1
  export SIBOOT_FROM_INSTALL
  python3 "$DOCS/bin/sibootv"
  unset SIBOOT_FROM_INSTALL
fi
