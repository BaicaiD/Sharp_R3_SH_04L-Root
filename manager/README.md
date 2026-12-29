# LSP Root Manager — SH-04L 用户态临时 Root 管理器（APK + Shizuku）

**一句话**：装一个 APK，点一下按钮，借助 Shizuku 的 shell 权限跑完内核提权链，
得到一个常驻的 root daemon（`lspd`）和标准 `su`，由 APK 充当授权管理器
（白名单 / 授权开关 / 日志），全程无需 PC 跑 exploit。

> 术语说明：Android 上没有 iOS 意义的「越狱（jailbreak）」，对应概念是
> **root / 提权**。本方案属于「用户态临时 root」：不改 boot、不刷内核模块、
> 不解锁 bootloader，重启后一切恢复原状。

---

## 1. 为什么不是 SukiSU / KernelSU / BakaSU

这些管理器都是**内核态 root 方案的前端**，需要内核里有对应的 hook
（prctl 魔数 / LKM 模块 / 修改 boot）。本机三条路全部封死：

| 路线 | 阻断点 |
|---|---|
| KernelSU / SukiSU（LKM  late-load） | `CONFIG_MODULE_SIG_FORCE=y`，未签名模块拒载 |
| 刷自编 boot（KernelSU 内核补丁） | `ro.boot.flash.locked=1`、`verifiedbootstate=green`，fastboot 拒刷 |
| 只装 Manager APK | 没有内核端，管理器连不上任何接口 |

所以本方案把 root 做成**纯用户态服务**：exploit 改写进程 cred 拿到 uid=0，
`lspd` 以 root 常驻，通过 unix socket 对外提供 `su` 语义 + 授权管理。
**APK 自己就是管理器**（等价于 Magisk Manager 的角色），不需要也无法对接
SukiSU 管理器。

## 2. 架构

```
┌─────────────────────────────────────────────────────────────┐
│ LSP Root Manager APK (uid 10xxx)                            │
│  · UI：一键提权 / 授权开关 / 日志 / su 测试                  │
│  · Shizuku API：bindUserService                             │
└───────────────┬─────────────────────────────────────────────┘
                │ binder（Shizuku 授权后）
┌───────────────▼─────────────────────────────────────────────┐
│ Shizuku UserService 进程 (uid 2000 shell, u:r:shell:s0)     │
│  · writeFile：把 APK 自带二进制写到 /data/local/tmp/lspd/   │
│  · exploit：执行 lsp_gl --lsp                               │
│  · ctl/sh：执行 lspctl / su                                 │
└───────────────┬─────────────────────────────────────────────┘
                │ Runtime.exec
┌───────────────▼─────────────────────────────────────────────┐
│ lsp_gl --lsp（内核提权链）                                   │
│  KGSL/slide → sendmsg_carrier → ghostlock_uaf → pipe_physrw │
│  → cred 改写（uid=0 + 全 caps + securebits=0）              │
│  → LSPRIV_PERMISSIVE=1（SELinux→permissive，内存态）        │
│  → LSP_EXEC_CMD：fork 子进程以 root 执行 ──────────────┐    │
└────────────────────────────────────────────────────────│────┘
┌────────────────────────────────────────────────────────▼────┐
│ lspd（root 常驻 daemon，setsid 双 fork 脱离会话）            │
│  · abstract unix socket "\0lsp_su"                          │
│  · SO_PEERCRED 取调用方 uid → 白名单鉴权                    │
│  · exec：fork + setresuid(0,0,0) + execvp，IO 走 SCM_RIGHTS │
│  · grant/revoke/list/status/log/stop 管理接口               │
└───────────────┬─────────────────────────────────────────────┘
                │
        ┌───────▼───────┐
        │ su / lspctl   │  ← adb shell、脚本、被授权的应用
        └───────────────┘
```

## 3. 组件

| 文件 | 说明 |
|---|---|
| `native/lspd.c` | root daemon：鉴权、白名单、exec 监督、日志 |
| `native/su.c` | su 客户端：`su [-c cmd] [-s shell] [-C cwd]`，退出码透传 |
| `native/lspctl.c` | 管理 CLI：`status/list/grant/revoke/log/stop/ping` |
| `native/lsp_proto.h` | 共享协议（abstract socket + SCM_RIGHTS） |
| `native/uidexec.c` | 测试辅助：以指定 uid 运行程序（验证白名单） |
| `apk/` | AndroidManifest / AIDL / Java 源码 |
| `build_apk.sh` | VM 端无 Gradle 构建链（NDK + aidl + javac + d8 + aapt2 + apksigner） |
| `LSPRootManager.apk` | 构建产物（arm64，minSdk 30 / target 31，debug 签名） |

APK 包名 `com.sh04l.lspmanager`。四个原生二进制以 `lib/arm64-v8a/lib*.so`
形式打包，安装后由 UserService 经 binder 分块写到 `/data/local/tmp/lspd/`。

### 授权策略

- **默认放行**：uid 0、uid 2000（shell）、管理器 APK 自身的 uid。
- **其它应用**：默认拒绝，需在 APK「应用授权」里打开开关（`lspctl grant <uid>`）。
- 管理操作（grant/revoke/stop）仅限默认放行三者。
- 白名单存 `/data/local/tmp/lspd/grants`（0600 root），日志 `lspd.log`（0644）。

### socket 协议（`\0lsp_su`）

请求一行文本（`\t` 分隔）：`exec\t<cwd>\t<argv0>\t...` 或管理命令。
exec 应答：`K` + SCM_RIGHTS 传 IO fd（拒绝时 `D` + 原因行）；
子进程结束后控制通道发 4 字节小端退出码。管理命令直接回文本。

## 4. 用法

### 4.1 首次

1. 安装 `LSPRootManager.apk`（`adb install -r` 或文件管理器）。
2. 安装并启动 Shizuku（`moe.shizuku.privileged.api`，本机已装 13.6.0）。
   每次开机后需重新启动 Shizuku：
   ```bash
   adb shell /data/app/~~*/moe.shizuku.privileged.api-*/lib/arm64/libshizuku.so
   ```
   （旧版写法 `sh /sdcard/Android/data/moe.shizuku.privileged.api/start.sh`；
   Android 11+ 也可在 Shizuku 里用「无线调试」免电脑启动。）
3. 打开 LSP Root Manager →「请求授权」→ 在 Shizuku 弹窗里允许。
4. 点「⚡ 一键提权」。10~60 秒后状态变绿：`ROOT 运行中`。

### 4.2 使用 root

```bash
# adb shell / 终端：
/data/local/tmp/lspd/su -c 'id'                 # uid=0(root)
export PATH=/data/local/tmp/lspd:$PATH          # 之后直接 su
su -c 'dd if=/dev/block/sde28 of=/data/local/tmp/boot_a.img'   # 提权后能做的事见 §6

# 管理：
/data/local/tmp/lspd/lspctl status
/data/local/tmp/lspd/lspctl grant 10335         # 授权某应用
/data/local/tmp/lspd/lspctl revoke 10335
/data/local/tmp/lspd/lspctl log 100
/data/local/tmp/lspd/lspctl stop                # 结束本次 root 会话
```

APK 内：应用授权开关、测试 su（shell 身份 / 本应用身份）、刷新日志、停止 Root。

### 4.3 重启后

内核 root、SELinux permissive、lspd、Shizuku **全部失效**（这是特性不是 bug：
不留任何持久改动）。重新：启动 Shizuku → 打开 APK → 一键提权。

## 5. 已验证（2026-12-29，SH-04L / 4.14.190-perf #5）

- APK → Shizuku UserService → `lsp_gl --lsp` → `ROOT reached (uid=0 euid=0)`，
  `securebits=0`、`CapEff=0x1ffffffffff`、SELinux permissive。
- `lspd` 常驻（daemon_uid=0，manager_uid=APK uid），设备稳定无 panic。
- `su -c id`（shell 身份）→ `uid=0(root) gid=0(root) groups=0(root)`。
- 本应用身份（uid 10310）直接执行 APK 自带 su → uid=0。
- 白名单：未授权 uid 10335 → `uid 10335 not granted` rc=1；
  grant 后 → uid=0 rc=0；revoke 后 → 再次拒绝。
- APK 授权开关（binder → lspctl）grant/revoke 均生效。
- 覆盖安装 APK 后 root 会话存活（lspd 已脱离会话）。

### 关键修复（本次）

1. **`LSP_EXEC_CMD`**（`exploit/src/core/lsp.c`）：提权成功后 fork 子进程以
   root 执行指定命令（拉起 lspd），父进程收尾退出。
2. **SIGUSR1 阻塞掩码**：app_process（ART）会阻塞 SIGUSR1，且 blocked mask
   跨 exec 继承。UserService 里跑 exploit 时 `raise(SIGUSR1)` 只挂起不投递，
   sigreturn 载体不武装 → 触发走垃圾指针 → **内核 panic 重启**。
   修复：链入口 `sigprocmask(SIG_SETMASK, &empty)`。
3. **安全闸**：B 线程必须确认 `g_handler_ran==1`（载体已武装）才置 phase=2，
   否则 phase=99 让主线程干净 abort —— 把潜在 panic 变成可重试的失败。
4. **securebits 清零**（上一轮已修）：exec 后保留完整 capabilities。

## 6. 提权完能做什么 / 限制

能做（本次开机内）：
- `dd` 读写任意分区（boot/dtbo/modem…，需 permissive）；
- 读写 `/data` 任意应用数据、改系统设置（`settings put`）、`pm install/uninstall`；
- 挂载/重挂载、`setenforce`、抓 logcat/dmesg、gdb 调试任意进程；
- 以 root 跑脚本、备份、改机（resetprop 需额外工具）。

限制：
- **重启失效**：cred/SELinux 都在内存里，boot 未动。
- **su 路径**：`/system` 只读（dm-verity），无法放 `/system/bin/su`。
  只找固定路径的第三方 root 应用发现不了本 su；支持自定义 su 路径或
  Shizuku 的应用不受影响。
- **交互式 shell** 走 socket 行式转发（无 pty），`sh -c` 与脚本完全正常。
- SELinux permissive 是全局内存态，`stop` 不会恢复 enforcing（重启才恢复）。

## 7. 构建

构建 VM（Ubuntu，`ricewine@192.168.219.129`）工具链：
NDK r25c、JDK 17、build-tools r34（aapt2/d8/aidl/apksigner/zipalign）、
platform-31 android.jar、Shizuku api/provider/aidl 13.1.5 AAR。

```bash
# 同步源码到 VM ~/lspbuild/{exploit/src, manager}
scp -r exploit/src VM:~/lspbuild/exploit/
scp -r manager VM:~/lspbuild/
# 一键构建（产物 ~/lspbuild/out/LSPRootManager.apk）
ssh VM 'bash ~/lspbuild/manager/build_apk.sh'
```

要点：javac 需 `-source 8 -target 8 -bootclasspath android.jar` +
`core-lambda-stubs.jar`；d8 需把 Shizuku **aidl** AAR 的 classes.jar 一并
dex 进去（`moe.shizuku.server.*` 运行时必需，漏掉会 NoClassDefFoundError）；
签名 keystore 放在 out/ 之外保证覆盖安装签名一致。

---

*仅供自有设备的安全研究。exploit 原理与偏移见 `../docs/11-lsp-chain.md`。*