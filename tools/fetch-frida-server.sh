#!/bin/sh
# 内置 frida-server 校验（不再联网下载）。
#
# 二进制随仓库自带：app/src/main/assets/frida-server/arm64（aarch64 ELF），
# 版本记录在同目录 version.txt。本脚本只做存在性 / ELF 魔数 / 架构校验，
# 供 CI 的 "Fetch bundled frida-server" 步骤调用；保留可选参数以兼容旧调用，
# 传入的版本号仅用于比对提示，不会触发下载。
#
#   sh tools/fetch-frida-server.sh           # 校验内置件
#   sh tools/fetch-frida-server.sh 17.30.1   # 可选：期望版本，仅提示比对
set -eu

WANTED_VERSION="${1:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/app/src/main/assets/frida-server/arm64"
VER_FILE="$ROOT/app/src/main/assets/frida-server/version.txt"

if [ ! -s "$BIN" ]; then
    echo "error: builtin frida-server missing: $BIN" >&2
    echo "error: restore the bundled aarch64 ELF under app/src/main/assets/frida-server/" >&2
    exit 1
fi
if [ ! -s "$VER_FILE" ]; then
    echo "error: builtin frida-server version.txt missing" >&2
    exit 1
fi

# 只接受 aarch64 的 ELF，防止误提交 x86_64 / zip 等非目标件。
# 注意 `od -An -tx1` 第一行带前导空格，先把空白全部剥掉再比。
if ! head -c 20 "$BIN" | od -An -tx1 | tr -d ' \n' | grep -q '^7f454c46'; then
    echo "error: builtin frida-server is not an ELF file" >&2
    exit 1
fi
# b7 00 = EM_AARCH64（x86_64 的 e_machine 是 3e 00）
if ! head -c 20 "$BIN" | od -An -tx1 | tr -d ' \n' | grep -q 'b700'; then
    echo "error: builtin frida-server is not an aarch64 ELF (e_machine != 0xb7)" >&2
    exit 1
fi

BUILTIN_VERSION="$(tr -d '[:space:]' < "$VER_FILE")"
echo "builtin frida-server $BUILTIN_VERSION ($(ls -lh "$BIN" | awk '{print $5}'))"

if [ -n "$WANTED_VERSION" ] && [ "$WANTED_VERSION" != "$BUILTIN_VERSION" ]; then
    echo "warn: requested $WANTED_VERSION but builtin is $BUILTIN_VERSION; using builtin" >&2
fi
echo "ok: bundled frida-server verified (no download)"
