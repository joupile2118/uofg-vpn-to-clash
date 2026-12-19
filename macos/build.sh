#!/bin/sh
# Build the thin, unprivileged libopenconnect binding with Apple Command Line Tools.
set -eu
umask 077
cd "$(dirname "$0")/.."
[ "$(uname -s)" = Darwin ] && [ "$(id -u)" != 0 ] || exit 1
dest="$PWD/.macos-runtime"
mkdir -p "$dest"
xcode-select -p >/dev/null 2>&1 || { echo "未检测到 Apple 命令行工具，请先运行 xcode-select --install。"; exit 1; }
if [ -r "$dest/openconnect.h" ] && [ -r "$dest/libopenconnect.5.dylib" ]; then
    include="$dest"
    library="$dest/libopenconnect.5.dylib"
else
    export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
    command -v brew >/dev/null || { echo "未找到 Homebrew，请先安装 Homebrew 和 OpenConnect。"; exit 1; }
    brew list --versions openconnect >/dev/null 2>&1 || brew install openconnect
    prefix=$(brew --prefix openconnect)
    include="$prefix/include"
    library="$prefix/lib/libopenconnect.dylib"
fi
temp=$(mktemp "$dest/native.XXXXXX")
trap 'rm -f "$temp"' EXIT
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -O2 -dynamiclib -install_name @loader_path/native.dylib \
    -I"$include" macos/native.c "$library" -o "$temp"
/usr/bin/python3 -IS -c 'import ctypes,sys; ctypes.CDLL(sys.argv[1]).uofg_connect' "$temp"
mv -f "$temp" "$dest/native.dylib"
echo "格大 VPN 原生组件已就绪。"
