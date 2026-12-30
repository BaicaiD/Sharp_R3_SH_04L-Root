#!/system/bin/sh
# handoff_bakasu.sh — LSPRootManager → BakaSU 授权交接（设备端，以 root 执行）
#
# 调用方式（由 lsp_gl 的 LSP_EXEC_CMD 以 root 拉起）：
#   /data/local/tmp/bakasu/handoff_bakasu.sh <managerUid>
#
# 前置：
#   lsp_gl --lsp 带 LSPRIV_PERMISSIVE=1 LSP_KEYRING_OPEN=1
#   （已清零 builtin_trusted_keys 的 restrict_link 并给 key->perm 补 USR WRITE）
#   kernelsu.ko 已按本次开机 kbase 用 syms_runtime.txt 补丁 + 签名（设备端或 VM）。
#
# 流程（真机验证通过）：
#   1. 保底拉起 lspd（保持 root 通道，直到交接完成才停）
#   2. 取本次开机 kbase（优先 lsp_gl 透传的 LSP_KASLR_BASE）
#   3. 校验 kernelsu.ko 与 .kbase 标记一致（KASLR 每 boot 变化）
#   4. keyadd 注入 modsign.der → builtin_trusted_keys
#   5. insmod kernelsu.ko allow_shell=1（4.14 LKM 首次引导放行）
#   6. 降权到 shell(uid=2000) 运行 ksu_exec：magic reboot 拿 ksu fd →
#      GRANT_ROOT 进入 u:r:ksu:s0 → ksud install（/system/bin/su 落地）
#   7. 验证 /system/bin/su -c id = uid=0 + u:r:ksu:s0 → 停 lspd 完成交接
#
# 状态文件：/data/local/tmp/bakasu/handoff.status
#   OK kbase=0x...            交接完成
#   NEED_PREPARE kbase=0x...  需先按本次 kbase 补丁+签名，随后重跑本脚本
#   FAIL <reason>             失败，见 handoff.log

D=/data/local/tmp/bakasu
DLD=/data/local/tmp/lspd
LOG=$D/handoff.log
ST=$D/handoff.status
MGR_UID="${1:-0}"

mkdir -p "$D"
: > "$LOG"
echo "RUNNING" > "$ST"

log() {
  echo "[handoff] $*" | tee -a "$LOG"
}

set_status() {
  echo "$1" > "$ST"
  chmod 644 "$ST"   # 以 shell 身份运行的 Atoll UserService 需要读取交接状态
  log "STATUS: $1"
}

fail() {
  set_status "FAIL $1"
  log "FAILED: $1"
  exit 1
}

log "start uid=$(id -u) managerUid=$MGR_UID env_kbase=${LSP_KASLR_BASE:-<none>}"

# ---- 1. 保底 lspd ----
if ! "$DLD/lspctl" ping 2>/dev/null | grep -q pong; then
  log "starting lspd (fallback root channel)"
  "$DLD/lspd" "$MGR_UID" >>"$LOG" 2>&1 &
  sleep 1
fi
"$DLD/lspctl" ping 2>/dev/null | grep -q pong || fail "lspd not available"

# ---- 2. 取 kbase ----
KBASE="${LSP_KASLR_BASE:-}"
if [ -z "$KBASE" ]; then
  KBASE=$(sed -n 's/.*kaslr_base=\(0x[0-9a-fA-F]*\).*/\1/p' "$DLD/last_exploit.log" 2>/dev/null | head -n 1)
fi
[ -n "$KBASE" ] || fail "kaslr_base unavailable"
log "kbase=$KBASE"

# ---- 3. 校验 .ko 是否按本次 kbase 准备 ----
KO=$D/kernelsu.ko
TAG=$D/.kbase
TAG_VAL=""
[ -f "$TAG" ] && TAG_VAL=$(tr -d ' \t\r\n' < "$TAG")
if [ ! -f "$KO" ] || [ "$TAG_VAL" != "$KBASE" ]; then
  log "kernelsu.ko not prepared for this boot (tag='${TAG_VAL:-none}')"
  log "run prepare_bakasu.sh on VM/PC, then re-run: $D/handoff_bakasu.sh"
  set_status "NEED_PREPARE kbase=$KBASE"
  exit 3
fi
log "kernelsu.ko matches kbase=$KBASE ($(wc -c < "$KO") bytes)"

# SELinux 在 insmod 完成后才会被 BakaSU 切回 Enforcing；趁 Permissive
# 先把脚本/二进制的可执行位补上（Enforcing 下 shell 域 root 不能 chmod）。
chmod 755 "$D/keyadd" "$D/ksud" "$D/ksu_exec" "$D/handoff_bakasu.sh" 2>/dev/null || true

# ---- 4. 注入签名证书 ----
if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then
  log "kernelsu already loaded, skip keyadd/insmod"
else
  log "keyadd modsign.der → builtin_trusted_keys"
  "$D/keyadd" "$D/modsign.der" lsp_module_signing >>"$LOG" 2>&1
  RC=$?
  if [ "$RC" -ne 0 ]; then
    if grep -q 'lsp_module_signing' /proc/keys 2>/dev/null; then
      log "keyadd returned $RC but cert already present, continue"
    else
      fail "keyadd failed (rc=$RC), check LSP_KEYRING_OPEN perm/restrict_link"
    fi
  fi

  log "insmod $KO allow_shell=1"
  insmod "$KO" allow_shell=1 >>"$LOG" 2>&1 || fail "insmod failed, see kmsg"

  I=0
  while [ "$I" -lt 10 ]; do
    grep -q '^kernelsu ' /proc/modules 2>/dev/null && break
    sleep 1
    I=$((I + 1))
  done
  grep -q '^kernelsu ' /proc/modules 2>/dev/null || fail "kernelsu not in /proc/modules"
  sleep 2  # 等待 crowning / apply_kernelsu_rules / setenforce(true)
fi
log "module: $(grep '^kernelsu ' /proc/modules)"

# ---- 5. 引导进入 ksu 域并执行 ksud install ----
# 4.14 上 late-load 尚未建立 allowlist，/data/adb 仅 ksu 域可访问。
# 降权到 uid=2000(shell，已被 syscall-redirect hook 覆盖) 运行 ksu_exec：
# magic reboot 获取 ksu fd → GRANT_ROOT → u:r:ksu:s0 → ksud install。
if [ -x "$D/ksu_exec" ]; then
  log "bootstrap ksu domain via ksu_exec → ksud install"
  "$D/ksu_exec" "$D/ksud" install >>"$LOG" 2>&1 || fail "ksu_exec/ksud install failed"
else
  fail "ksu_exec missing (required for 4.14 late-load bootstrap)"
fi
log "ksud install OK"

# ---- 6. 验证 su_compat 与 SELinux ----
log "getenforce=$(getenforce)"
# ksud install 在部分 4.14 late-load 场景下会短暂停留 Permissive，主动恢复 Enforcing
if [ "$(getenforce)" = "Permissive" ]; then
  "$D/ksu_exec" /system/bin/su -c "setenforce 1" >>"$LOG" 2>&1 || true
  log "getenforce(after)=$(getenforce)"
fi
# handoff 脚本自身进程处于 u:r:shell:s0 且未标记，su_compat 只重定向已标记
# 进程；因此通过 ksu_exec 进入 ksu 域后再验证 /system/bin/su。
SU_ID=$("$D/ksu_exec" /system/bin/su -c id 2>&1)
log "/system/bin/su -c id (in ksu domain): $SU_ID"
echo "$SU_ID" | grep -q 'uid=0(root)' && echo "$SU_ID" | grep -q 'u:r:ksu:s0' \
  || fail "su_compat verification failed: $SU_ID"

# ---- 7. 交接完成，停 lspd ----
log "handoff complete: stopping lspd, BakaSU takes over su authorization"
"$DLD/lspctl" stop >>"$LOG" 2>&1
set_status "OK kbase=$KBASE"
exit 0
