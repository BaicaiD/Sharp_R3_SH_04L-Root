#!/bin/bash
# prepare_bakasu.sh — 按本次开机 KASLR 基址补丁+签名 BakaSU .ko 并推送到设备
#
# 两种运行方式：
#   A) 在构建 VM 上直接运行（~/modsign 含 modsign.key 私钥、sign-file、
#      syms_runtime.txt、patch_ko_stubs.py，且 VM 能看到 adb 设备）
#   B) 在 Windows/Mac 上运行：设置 VM_SSH 指向构建 VM，本地用 adb 取 kbase / 推送，
#      补丁与签名通过 ssh 在 VM 完成，结果以 base64 回传，私钥不出 VM。
#      例：VM_SSH="ssh -i <path/to/key> <user>@<build-host>" \
#            bash prepare_bakasu.sh
#
# 用法：
#   bash prepare_bakasu.sh [--kbase 0xffffff8358680000] [--handoff]
#     --kbase   显式指定 kbase；默认从设备 last_exploit.log 读取
#     --handoff 推送后以 root 触发设备端 handoff_bakasu.sh（需 lspd 仍在运行）
#
# 关键点：
#   - syms_runtime.txt 是运行内核 kallsyms_lookup_name 导出的精确偏移（不能用
#     kernel.elf 生成的 syms.txt：42/223 个符号偏差 -128/-152/-2048 字节）；
#   - patch_ko_stubs.py 把函数符号改为模块内绝对跳转桩、数据符号改为 SHN_ABS；
#   - 顺序不可反：先补丁，再 sign-file（签名覆盖整个 .ko 文件）；
#   - KASLR 每 boot 变化，重启后必须重新执行。
set -e

HERE=$(cd "$(dirname "$0")" && pwd)
SIGN=${SIGN_DIR:-$HOME/modsign}
VM_SSH=${VM_SSH:-""}
D=/data/local/tmp/bakasu
DLD=/data/local/tmp/lspd
KBASE=""

# Git Bash / MSYS 会把 adb push 的 /data/... 误转换成 Windows 路径；
# 关闭转换，并把本地源路径转成 Windows 形式供 Windows 版 adb 使用。
ADB_SRC_PREFIX=""
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    export MSYS_NO_PATHCONV=1
    ADB_SRC_PREFIX=1
    ;;
esac
to_adb_src() { [ -n "$ADB_SRC_PREFIX" ] && cygpath -w "$1" || echo "$1"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --kbase) KBASE="$2"; shift 2 ;;
    --handoff) DO_HANDOFF=1; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

# ---- 1. 从设备取本次开机 kbase（以最新 exploit 日志为准，避免残留 status 误导）----
if [ -z "$KBASE" ]; then
  KBASE=$(adb shell "sed -n 's/.*kaslr_base=\(0x[0-9a-fA-F]*\).*/\\1/p' $DLD/last_exploit.log 2>/dev/null | head -n 1" | tr -d '\r\n')
fi
if [ -z "$KBASE" ]; then
  KBASE=$(adb shell "cat $D/handoff.status 2>/dev/null | sed -n 's/.*kbase=\(0x[0-9a-fA-F]*\).*/\\1/p' | head -n 1" | tr -d '\r\n')
fi
[ -n "$KBASE" ] || { echo "cannot obtain kbase from device; run exploit first or pass --kbase" >&2; exit 1; }
echo "[prepare] kbase=$KBASE"

PATCHER="$HERE/patch_ko_stubs.py"

# ---- 2+3. 补丁未定义符号 + 用 modsign.key 签名全文 ----
OUT=$SIGN/kernelsu-patched.ko
if [ -n "$VM_SSH" ]; then
  echo "[prepare] remote patch_ko_stubs + sign-file via ssh (kbase=$KBASE) ..."
  mkdir -p "$SIGN"
  $VM_SSH "cd ~/modsign && python3 ~/modsign/patch_ko_stubs.py kernelsu-stripped.ko syms_runtime.txt '$KBASE' kernelsu-patched.ko && ./sign-file sha512 modsign.key modsign.der kernelsu-patched.ko && base64 -w0 kernelsu-patched.ko" \
    | base64 -d > "$OUT"
else
  echo "[prepare] patch_ko_stubs.py ..."
  python3 "$PATCHER" "$SIGN/kernelsu-stripped.ko" "$SIGN/syms_runtime.txt" "$KBASE" "$OUT"
  echo "[prepare] sign-file sha512 ..."
  "$SIGN/sign-file" sha512 "$SIGN/modsign.key" "$SIGN/modsign.der" "$OUT"
fi
[ -s "$OUT" ] || { echo "patched/signed .ko empty" >&2; exit 1; }
echo "[prepare] .ko ready: $(wc -c < "$OUT") bytes"

# ---- 4. 推送 .ko、kbase 标记与交接组件 ----
adb shell "mkdir -p $D"
adb push "$(to_adb_src "$OUT")" "$D/kernelsu.ko"
printf '%s\n' "$KBASE" > "$SIGN/.kbase.device"
adb push "$(to_adb_src "$SIGN/.kbase.device")" "$D/.kbase"
for f in keyadd ksud ksu_exec modsign.der handoff_bakasu.sh; do
  if [ -f "$HERE/$f" ]; then
    adb push "$(to_adb_src "$HERE/$f")" "$D/$f"
  fi
done
adb shell "chmod 755 $D/keyadd $D/ksud $D/ksu_exec $D/handoff_bakasu.sh 2>/dev/null || true"
echo "[prepare] pushed kernelsu.ko + .kbase=$KBASE to $D"

# ---- 5. 可选：立即触发设备端交接 ----
if [ "$DO_HANDOFF" = "1" ]; then
  echo "[prepare] triggering handoff_bakasu.sh ..."
  adb shell "$D/handoff_bakasu.sh"
  adb shell "cat $D/handoff.status"
fi
