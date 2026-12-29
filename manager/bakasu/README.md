# BakaSU 适配（Kagerou 模式）—— 进度档案与复现指南

**目标**：按 [Kagerou](https://github.com/hsh114514/Kagerou)（908SH/4.19 临时 root + LKM）的模式，
让 **BakaSU 管理器**（原 ReSukiSU，`com.resukisu.resukisu`）在 SH-04L（4.14.190-perf，BL 锁）上
接管 exploit 拿到的临时 root：`exploit → 绕过模块签名 → insmod BakaSU LKM → ksud → 管理器授权`。

**状态（2026-12-29 12:50）**：内核模块已编译+签名链路打通，管理器已安装；
**卡在最后一步 `add_key` EACCES，根因已定位、修复方案已确定，尚未实施验证**（见 §6）。

---

## 1. 已完成

| 项 | 状态 |
|---|---|
| BakaSU 内核模块对 SH-04L 4.14 编译 | ✅ `kernelsu.ko`（strip 后 398 KB，226 个未定义符号全部可由 kernel.elf 解析） |
| 4.14 兼容补丁（8 处） | ✅ `sh04l-4.14.patch`（178 行，相对 Baka-SU/BakaSU main） |
| 无 KPROBES 的 reboot 魔数 hook | ✅ 改用 syscall-redirect hook（`ksu_hook_reboot`） |
| MODULE_SIG_FORCE 绕过路线 | ✅ 数据路线：清零 builtin keyring 的 `restrict_link`（`LSP_KEYRING_OPEN`，已真机执行成功） |
| 符号绝对化 + 签名工具链 | ✅ `kopatch`（C 移植 Kagerou patch_ko.py）+ `sign-file` + 自签证书 |
| 管理器 APK | ✅ `BakaSU_v1.0.0_35341-arm64-v8a-release.apk` 已装；证书 SHA-256 `d3469712…df64` 与内核 `EXPECTED_HASH_BAKASU` 完全匹配（crowning 可通过） |
| ksud | ✅ 从管理器 `lib/arm64-v8a/libksud.so` 提取（6 MB） |
| 真机 exploit（含 keyring 开放） | ✅ 两次开机各成功一次；`restrict_link cleared` 日志确认 |

## 2. 关键事实（本机实测/反汇编验证）

- 运行内核 `CONFIG_MODULE_SIG_FORCE=y`、`# CONFIG_KPROBES is not set`、`CONFIG_MODVERSIONS=y`、
  `# CONFIG_MODULE_FORCE_LOAD`、`# CONFIG_SECONDARY_TRUSTED_KEYRING`、`CONFIG_HAVE_SYSCALL_TRACEPOINTS=y`、
  `__tracepoint_sys_enter` 已导出（tracepoint hook 可行）。
- **`sig_enforce` 在运行内核里不存在**（源码有 `module_param(sig_enforce, bool_enable_only, 0644)`，
  但运行镜像中无该字符串/符号 → 编译期常量折叠，sysfs 路线死）。OSS 源码比运行内核略新，
  **结构体偏移必须以 kernel.elf 反汇编为准，不能信源码 offsetof**。
- `builtin_trusted_keys` 指针变量 @ `kbase + 0x2814b90`（kernel.elf 符号）。
- `key->restrict_link` @ `key + 200 (0xc8)` —— `keyring_restrict` 反汇编 `str x20,[x23,#200]` 验证 ✅。
- **`key->perm` @ `key + 120 (0x78)`**（uid@112, gid@116, perm@120）——
  `key_task_permission` 反汇编验证；与源码布局（perm@112）差 8 字节！
- builtin keyring perm = `0x1f0b0000`：KEY_USR 位 = `0x0b`（VIEW|READ|SEARCH，**无 WRITE**）。
- `key_task_permission`：owner 匹配用 `perm>>16`（USR 位），possessor 才用 `perm>>24`（POS 位）。
- 模块自带**空 `__versions` 节**（MODPOST 无 Module.symvers 时生成）：`check_version`
  `versindex!=0` 且找不到条目 → `pr_warn_once` 后放行 → **无需全量编译内核取 CRC**。
- KASLR 每次开机变化 → `.ko` 必须**按本次开机的 kbase** 补丁后再签名（签名覆盖全文，
  先补丁后签名；同一 boot 内 kbase 不变）。
- BakaSU late-load（insmod 非 pid 1）：模块自己 `apply_kernelsu_rules()` + `cache_sid()` +
  `escape_to_root_for_init()` + crowning + **自动恢复 enforcing**（无需 magiskpolicy，
  与 Kagerou 的 KernelSU-Next 不同）。
- 管理器包名 `com.resukisu.resukisu`（throne_tracker.c:158 白名单）。

## 3. 文件清单

本目录（`manager/bakasu/`）：
- `sh04l-4.14.patch` —— BakaSU 内核 4.14 适配补丁（git diff）
- `build_bakasu.sh` —— VM 端复现构建脚本
- `kernelsu-stripped.ko` —— 未补丁模块（strip-debug，含 symtab）
- `syms.txt` —— kernel.elf 全符号偏移表（name offset-from-_text，122468 条）
- `modsign.der` —— 模块签名证书（公钥）
- `kopatch` / `keyadd` —— arm64 设备端工具（源码在 `../native/kopatch.c`、`keyadd.c`）
- `lsp_gl` —— 含 `LSP_KEYRING_OPEN` 的 exploit（源码在 -Root 仓库 exploit/src/core/lsp.c）
- `ksud`、`bakasu-manager.apk` —— 管理器组件（已一并入 git 保存；也可从 BakaSU v1.0.0 release 重新下载）
- `kernelsu-patched.ko` —— 已按 kbase `0xffffff8358680000`（2026-12-29 第二次开机）补丁+签名的样本；
  **KASLR 每 boot 变化，此文件仅供对照，实际加载必须按当次 kbase 重新补丁签名**

VM（`ricewine@192.168.219.129`，key `D:/Google/dsh-ssh/sh04l_kbuild_key`）：
- `~/bakasu/` —— 已打补丁的 BakaSU 源码（main，v1.0.0 后）
- `~/kb_sh04l/` —— SH-04L 内核 O= 构建树（modules_prepare 已完成，kernel.release=4.14.190-perf）
- `~/sh04l_src/SH-04L_030000/LINUX/android/kernel/msm-4.14` —— 内核源码（source 软链）
- `~/clang10d/bin/clang` —— **clang 10.0.6**（匹配设备内核 10.0.7；~/clang10 实为 9.0.8）
- `~/tc/bin/` —— CROSS_COMPILE shim（aarch64-linux-android-ld → NDK ld.lld 等）
- `~/modsign/` —— modsign.key（**私钥，勿入库**）、sign-file、kopatch-x86、kernelsu-patched.ko
- `~/sym/kernel.elf` —— 运行内核符号 ELF（vmlinux-to-elf 产物）
- `~/kagerou/` —— Kagerou 参考实现（ksu_load.sh / ksu_enforce.sh / patch_ko.py）
- `~/bakasu-sh04l-syms.txt` —— syms.txt 原本

## 4. 构建复现（VM）

```bash
# 0) 内核树 prepare（已做过；重做时）
export PATH=~/tc/bin:$PATH
make -C ~/kb_sh04l ARCH=arm64 CC=~/clang10d/bin/clang CLANG_TRIPLE=aarch64-linux-gnu- \
     CROSS_COMPILE=aarch64-linux-android- HOSTCC=gcc modules_prepare -j8
# flask.h（已生成在源码树 security/selinux/；重做时）
cd ~/kb_sh04l && scripts/selinux/genheaders/genheaders security/selinux/flask.h security/selinux/av_permissions.h
cp security/selinux/{flask.h,av_permissions.h} ~/sh04l_src/.../msm-4.14/security/selinux/

# 1) 模块（补丁已打在 ~/bakasu；新克隆时 git apply sh04l-4.14.patch）
make -C ~/kb_sh04l ARCH=arm64 CC=~/clang10d/bin/clang CLANG_TRIPLE=aarch64-linux-gnu- \
     CROSS_COMPILE=aarch64-linux-android- HOSTCC=gcc M=~/bakasu/kernel \
     CONFIG_KSU=m CONFIG_KSU_TRACEPOINT_HOOK=y CONFIG_KSU_MULTI_MANAGER_SUPPORT=y modules -j8
llvm-strip --strip-debug ~/bakasu/kernel/kernelsu.ko -o ~/modsign/kernelsu-stripped.ko

# 2) 每次开机：exploit 拿 kbase → 补丁 → 签名
adb shell 'cd /data/local/tmp/bakasu && LSPRIV_PERMISSIVE=1 LSP_KEYRING_OPEN=1 \
  LSP_EXEC_CMD="/data/local/tmp/lspd/lspd 2000" ./lsp_gl --lsp'   # 日志含 kaslr_base=0x…
./kopatch-x86 kernelsu-stripped.ko syms.txt <KBASE> kernelsu-patched.ko
./sign-file sha512 modsign.key modsign.der kernelsu-patched.ko
adb push kernelsu-patched.ko /data/local/tmp/bakasu/kernelsu.ko

# 3) 加载（root）
su -c './keyadd modsign.der && insmod kernelsu.ko && cat /proc/modules'
su -c '/data/local/tmp/bakasu/ksud install'   # 从 /data/local/tmp 跑，勿从 /data/adb/ksud
# 管理器: am start -n com.resukisu.resukisu/<launcher>
```

## 5. 补丁内容（sh04l-4.14.patch 摘要）

1. `hook/syscall_hook.h`：arm64 <4.17 补 `typedef long (*syscall_fn_t)(const struct pt_regs*)`
   （4.14 的 sys_call_table 是 `void*[]`，无此类型）。
2. `compat/kernel_compat.h`：`strncpy_from_user_nofault` 宏映射到已有 `ksu_strncpy_from_user_nofault`；
   补 `sizeof_field`；补 `copy_{from,to}_user_nofault`（pagefault_disable + __copy_*_user_inatomic）。
3. `Kbuild`：<5.10 不编译 `manager/pkg_observer.o`（5.x fsnotify API，4.14 编不过；
   init 期 crowning 已够用）。
4. `manager/manager_observer.h`：<5.10 也用 stub。
5. `supercall/supercall.c`：`!CONFIG_KPROBES` 时用 `ksu_register_syscall_hook(__NR_reboot, ksu_hook_reboot)`
   替代 kprobe 拦截魔数 reboot（0xDEADBEEF/0xCAFEBABE）；compat 表同理；exit 反注册。
   补 `#include "compat/syscall_no.h"`。
6. seccomp：BakaSU 已内置 <5.10 分支 `disable_seccomp()`（setuid_hook.c），无需 alioth 0015 补丁。

## 6. 剩余工作（下一步，按序）

1. **修 add_key EACCES（根因已定位）**：`LSP_KEYRING_OPEN` 里除清零 `restrict_link`（key+200）外，
   **再写 `key + 0x78 (120) = 0x3f3f3f3f`（key->perm，4 字节）**，给 USR 位补 WRITE。
   偏移已用运行内核 `key_task_permission` 反汇编验证（`ldr w8,[x22,#120]`）。
   改 `-Root/exploit/src/core/lsp.c` 的 LSP_KEYRING_OPEN 块 → 重编 lsp_gl。
2. 重启设备（每 boot 只跑一次 exploit）→ 跑新 lsp_gl（三环境变量）→ 取 kbase。
3. VM 补丁+签名 → push → `keyadd`（应成功）→ `insmod`（看 dmesg：crowning/hook/enforcing）。
4. `ksud install` → `/system/bin/su -c id`（内核 su_compat 重定向到 ksud）→ 打开管理器验证授权 UI。
5. 若 insmod 报 vermagic/CRC/PLT 类错误：对照 §2 排查；SHN_ABS 的 CALL26 重定位若超出
   PLT 处理范围，参考 Kagerou patch_ko.py 在 4.19 的成功经验。
6. 集成进 LSP Root Manager APK（Kagerou 模式一键化）：assets 带 ko/ksud/证书/kopatch，
   exploit 后读 kbase → Java 侧 ELF 补丁 → 签名需设备端 openssl（或每次开机由 PC/VM 代签）。
7. 注意：第一次 keyring 尝试后设备出现过一次 RCU stall 重启（pstore 已损，无法定论）；
   偏移均经反汇编验证正确，重试时先观察稳定性。exploit 每 boot 限一次。

## 7. 相关已完成工作

- LSP Root Manager APK（Shizuku 一键提权 + 用户态 su 授权）：已真机验证并推送，
  见 `../README.md`，commit `6db3bed`。BakaSU 路线成功后可与之并存或取代。
- SukiSU Nova v3.0.0 已安装测试：显示「未安装」（缺内核端）；其 LKM 同样需本适配流程，
  但 BakaSU 的 4.14 兼容层更完整，故选择 BakaSU。