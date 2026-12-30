#!/bin/bash
# BakaSU LKM for SH-04L (4.14.190-perf) — VM 端复现构建脚本
# 在 Linux 构建机上执行；路径按本机环境调整（见根目录 README）
set -e
K=$HOME/sh04l_src/SH-04L_030000/LINUX/android/kernel/msm-4.14
O=$HOME/kb_sh04l
CC=$HOME/clang10d/bin/clang          # clang 10.0.6，匹配设备内核编译器
NDK=$HOME/android-ndk/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin
export PATH=$HOME/tc/bin:$PATH       # CROSS_COMPILE shim（ld → NDK ld.lld 等）

MAKE_ARGS="ARCH=arm64 CC=$CC CLANG_TRIPLE=aarch64-linux-gnu- CROSS_COMPILE=aarch64-linux-android- HOSTCC=gcc"

# 0) 内核树 prepare（已完成过；全新环境才需要）
if [ ! -f "$O/include/config/kernel.release" ]; then
  make -C "$O" $MAKE_ARGS modules_prepare -j8
  make -C "$O" ARCH=arm64 HOSTCC=gcc scripts/selinux/genheaders/genheaders
  (cd "$O" && scripts/selinux/genheaders/genheaders security/selinux/flask.h security/selinux/av_permissions.h)
  cp "$O/security/selinux/flask.h" "$O/security/selinux/av_permissions.h" "$K/security/selinux/"
fi

# 1) BakaSU 源码 + 4.14 适配补丁
if [ ! -d "$HOME/bakasu" ]; then
  git clone --depth 1 https://github.com/Baka-SU/BakaSU "$HOME/bakasu"
  (cd "$HOME/bakasu" && git apply "$(dirname "$0")/sh04l-4.14.patch")
fi

# 2) 编译模块（tracepoint hook：本机无 KPROBES，有 __tracepoint_sys_enter）
make -C "$O" $MAKE_ARGS M=$HOME/bakasu/kernel \
  CONFIG_KSU=m CONFIG_KSU_TRACEPOINT_HOOK=y CONFIG_KSU_MULTI_MANAGER_SUPPORT=y modules -j8
mkdir -p "$HOME/modsign"
"$NDK/llvm-strip" --strip-debug "$HOME/bakasu/kernel/kernelsu.ko" -o "$HOME/modsign/kernelsu-stripped.ko"

# 3) 签名密钥（已存在则跳过；私钥勿入库）
if [ ! -f "$HOME/modsign/modsign.key" ]; then
  (cd "$HOME/modsign" && openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout modsign.key -out modsign.der -outform DER -days 3650 \
    -subj "/CN=LSP SH-04L Module Signing/")
fi
gcc "$K/scripts/sign-file.c" -o "$HOME/modsign/sign-file" -lcrypto
gcc -O2 -Wall "$(dirname "$0")/../native/kopatch.c" -o "$HOME/modsign/kopatch-x86"

# 4) 符号偏移表（kernel.elf → name offset-from-_text；_text=0xffffff8008080000）
if [ ! -f "$HOME/modsign/syms.txt" ]; then
  python3 - <<'PY'
import os, subprocess
text = 0xffffff8008080000
out = subprocess.run(["nm", os.path.expanduser("~/sym/kernel.elf")], capture_output=True, text=True).stdout
with open(os.path.expanduser("~/modsign/syms.txt"), "w") as f:
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3 and p[1] in "tTdDbBrRwWvV":
            try: f.write(f"{p[2]} {int(p[0],16)-text:x}\n")
            except ValueError: pass
PY
fi

echo "==== 构建完成。每次开机后执行（KBASE 取自 exploit 日志 kaslr_base=0x…）===="
cat <<'EOF'
cd ~/modsign
./kopatch-x86 kernelsu-stripped.ko syms.txt <KBASE> kernelsu-patched.ko
./sign-file sha512 modsign.key modsign.der kernelsu-patched.ko
# 设备端（exploit 已带 LSP_KEYRING_OPEN=1 LSPRIV_PERMISSIVE=1 跑过）：
#   adb push kernelsu-patched.ko /data/local/tmp/bakasu/kernelsu.ko
#   su -c './keyadd modsign.der && insmod kernelsu.ko'
#   su -c './ksud install'
EOF