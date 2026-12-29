#!/bin/bash
# build_apk.sh — 在构建 VM 上运行（无 Gradle 手工链）
# 前置：源码已同步到 ~/lspbuild/{exploit/src, manager}
# 产物：~/lspbuild/out/LSPRootManager.apk + 四个 arm64 原生二进制
set -e

AB=$HOME/apkbuild
JDK=$AB/jdk-17.0.21.1+2/bin
export JAVA_HOME=$AB/jdk-17.0.21.1+2
export PATH="$JDK:$PATH"
BT=$AB/bt/android-14
PLAT=$AB/plat/android-12/android.jar
API=$AB/shizuku_api/classes.jar
PROV=$AB/shizuku_provider/classes.jar
SAIDL=$AB/shizuku_aidl/classes.jar   # moe.shizuku.server.* AIDL stubs（api 的运行时依赖）
CC=$HOME/android-ndk/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang

SRC=$HOME/lspbuild
OUT=$SRC/out
rm -rf "$OUT"
mkdir -p "$OUT/gen" "$OUT/classes" "$OUT/dex" "$OUT/staging/lib/arm64-v8a"

echo "==== [1/7] 原生二进制 (NDK r25c, arm64) ===="
ES=$SRC/exploit/src
$CC -O2 -w -I"$ES/core" -I"$ES/devices" \
  -DTARGET_CONFIG_H=\"sh04l/target.h\" -DUSE_SENDMSG_CARRIER=1 \
  -fPIE -pie -pthread \
  "$ES/core/main.c" "$ES/core/util.c" "$ES/core/slide.c" "$ES/core/slide_kgsl.c" \
  "$ES/core/fops.c" "$ES/core/pipe_physrw.c" "$ES/core/root.c" "$ES/core/miniadb.c" \
  "$ES/core/umh_root.c" "$ES/core/sendmsg_carrier.c" "$ES/core/kstack.c" \
  "$ES/core/ghostlock_uaf.c" "$ES/core/lsp.c" \
  -llog -o "$OUT/staging/lib/arm64-v8a/liblsp_gl.so"

MN=$SRC/manager/native
$CC -O2 -Wall -I"$MN" "$MN/lspd.c"   -o "$OUT/staging/lib/arm64-v8a/liblspd.so"
$CC -O2 -Wall -I"$MN" "$MN/su.c"     -o "$OUT/staging/lib/arm64-v8a/libsu.so"
$CC -O2 -Wall -I"$MN" "$MN/lspctl.c" -o "$OUT/staging/lib/arm64-v8a/liblspctl.so"
ls -la "$OUT/staging/lib/arm64-v8a/"

echo "==== [2/7] AIDL ===="
"$BT/aidl" -I"$SRC/manager/apk/aidl" -o"$OUT/gen" \
  "$SRC/manager/apk/aidl/com/sh04l/lspmanager/ILspUserService.aidl"
find "$OUT/gen" -name '*.java'

echo "==== [3/7] javac ===="
"$JDK/javac" -source 8 -target 8 -encoding UTF-8 \
  -bootclasspath "$PLAT" \
  -cp "$PLAT:$API:$PROV:$SAIDL:$BT/core-lambda-stubs.jar" \
  -d "$OUT/classes" \
  $(find "$SRC/manager/apk/src" "$OUT/gen" -name '*.java')
test -f "$OUT/classes/com/sh04l/lspmanager/MainActivity.class"

echo "==== [4/7] d8 → classes.dex ===="
"$BT/d8" --release --lib "$PLAT" --min-api 30 --output "$OUT/dex" \
  $(find "$OUT/classes" -name '*.class') "$API" "$PROV" "$SAIDL"
test -f "$OUT/dex/classes.dex"

echo "==== [5/7] aapt2 link ===="
"$BT/aapt2" link -o "$OUT/base.apk" -I "$PLAT" \
  --manifest "$SRC/manager/apk/AndroidManifest.xml" \
  --min-sdk-version 30 --target-sdk-version 31 \
  --version-code 1 --version-name 1.0 --auto-add-overlay

echo "==== [6/7] 打包 dex + libs ===="
cp "$OUT/dex/classes.dex" "$OUT/staging/"
if command -v zip >/dev/null 2>&1; then
  (cd "$OUT/staging" && zip -q -r ../base.apk classes.dex lib)
else
  python3 - "$OUT" <<'PY'
import sys, os, zipfile
out = sys.argv[1]
with zipfile.ZipFile(os.path.join(out, 'base.apk'), 'a', zipfile.ZIP_DEFLATED) as z:
    z.write(os.path.join(out, 'staging/classes.dex'), 'classes.dex')
    libdir = os.path.join(out, 'staging/lib/arm64-v8a')
    for f in os.listdir(libdir):
        z.write(os.path.join(libdir, f), 'lib/arm64-v8a/' + f)
PY
fi

echo "==== [7/7] zipalign + sign ===="
"$BT/zipalign" -f -p 4 "$OUT/base.apk" "$OUT/aligned.apk"
KS=$SRC/debug.keystore   # 放在 OUT 之外，保证多次构建签名一致（可覆盖安装）
if [ ! -f "$KS" ]; then
  "$JDK/keytool" -genkeypair -keystore "$KS" -storepass android -keypass android \
    -alias androiddebugkey -dname "CN=Android Debug,O=Android,C=US" \
    -keyalg RSA -keysize 2048 -validity 10000
fi
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --out "$OUT/LSPRootManager.apk" "$OUT/aligned.apk"
"$BT/apksigner" verify "$OUT/LSPRootManager.apk" && echo "SIGN OK"
ls -la "$OUT/LSPRootManager.apk"
echo "BUILD DONE"