<div align="center">

# Atoll — Sharp R3 SH-04L 临时 Root 方案

**AQUOS R3 (SH-04L) / SM8150 / Android 11 / `4.14.190-perf #5` · bootloader 已锁 · SELinux Enforcing**

![kernel](https://img.shields.io/badge/kernel-4.14.190--perf%20%235-0F9D58)
![android](https://img.shields.io/badge/Android-11-3DDC84?logo=android&logoColor=white)
![root](https://img.shields.io/badge/root-uid%3D0-3DDC84)
![persist](https://img.shields.io/badge/重启-自动恢复原状-EA4335)

</div>

## 这是什么

在 bootloader 已锁、dm-verity 锁 `/system` 的 SH-04L 上，通过内核漏洞在内存中取得临时 root，
再把 su 授权交给 **BakaSU（KernelSU 内核模块）**；**Atoll** 管理器 APK 负责一键完成整个流程。
不解锁、不刷 boot、不改系统分区，重启后一切恢复原状。

| 组成 | 说明 |
|---|---|
| `exploit/` · `bin/lsp_gl_arm64` | 内核提权链：futex PI UAF → sigreturn 栈载体 → `rb_erase` 写原语 → configfs 任意读写 → cred 提权 |
| `manager/LSPRootManager.apk`（应用名 **Atoll**） | Shizuku 免 PC 一键提权并交接 BakaSU、模块管理（重启 zygote / 引导 Zygisk / 引导 LSPosed）、独立日志与关于页 |
| `manager/apk/` | Atoll 完整构建输入：Manifest / AIDL / Java / 资源 / assets / native / 构建脚本 |
| `manager/bakasu/` | BakaSU 4.14 LKM 兼容补丁、精确符号表、设备端补丁签名与交接脚本 |
| `docs/11-lsp-chain.md` | 提权链偏移、推导与调试记录 |
| `boot_dump/` | 从本机提取的 `boot_a` 分区（image / kernel / ramdisk） |
| `old` 分支 | 早期走不通的路线（GhostLock / KernelSnitch / pselect / CVE-2026-64560 评估等）完整归档 |

## 快速开始

**方式 A：Atoll APK（推荐，免 PC）**

1. 安装并启动 [Shizuku](https://github.com/RikkaApps/Shizuku)，给 Atoll 授权。
2. 安装 `manager/LSPRootManager.apk`，打开后点「提权并交接给 BakaSU」。
3. 成功后出现「提权交接成功 · BakaSU 已接管」提示；如需 Zygisk / LSPosed，点「模块管理」合并更新，再点「引导 LSPosed」。
4. 验证：

```bash
adb shell /system/bin/su -c id     # uid=0(root) ... context=u:r:ksu:s0
adb shell getenforce                # Enforcing
```

**方式 B：adb 命令行直接提权**

```bash
adb push bin/lsp_gl_arm64 /data/local/tmp/lsp_gl
adb shell 'chmod 755 /data/local/tmp/lsp_gl; cd /data/local/tmp && LSPRIV_PERMISSIVE=1 ./lsp_gl --lsp'
```

| 环境变量 | 作用 |
|---|---|
| `LSPRIV_PERMISSIVE=1` | 内存关闭 SELinux enforcing（重启恢复） |
| `LSP_EXEC_SHELL=1` / `LSP_EXEC_CMD='<cmd>'` | root 后执行 shell 或指定命令 |
| `LSP_KEYRING_OPEN=1` | 打开 `builtin_trusted_keys`，允许注入自签证书以加载自编 `.ko` |
| `LSP_KASLR_BASE`（输出） | 透传本次开机 `kaslr_base=0x…` 给交接子进程 |

**方式 C：从源码构建 Atoll APK**

构建输入全部位于 `manager/apk/`（含 `build.sh`、Java/AIDL/资源与 `assets/` 运行期组件），
原生二进制源码位于 `manager/native/`。在 Linux x86_64 构建机准备 JDK 17、Android build-tools
（`aapt2`/`aidl`/`d8`/`zipalign`/`apksigner`）、NDK r25c 与 Shizuku API jar 后，
按 `manager/apk/build.sh` 顶部注释配置工具路径并执行即可产出 `manager/LSPRootManager.apk`。

## 原理

```
FUTEX_CMP_REQUEUE_PI → -EDEADLK（rt_waiter 悬空 UAF）
  → rt_sigreturn 把 0x200B vregs 拷进内核栈，覆盖 do_futex 的 rt_waiter
  → sched_setattr 触发 rt_mutex_adjust_prio_chain
  → rb_erase 受控写：*(ashmem_misc.fops) = 栈上 fake fops
  → configfs 读写 = 内核任意读写 → 遍历 task 链表改自身 cred → uid=0
```

拿到 root 后，通过 `LSP_KEYRING_OPEN` 将自签证书注入 `builtin_trusted_keys`，
由设备端完成 ELF 符号绝对化与 PKCS#7/SHA-512 签名，`insmod` BakaSU 内核模块并执行 `ksud install`。
针对 4.14 内核补齐了 syscall ABI、supercall、tracepoint、SELinux 域与 allowlist，
并在 `<4.17` 禁用不兼容的 32 位 compat syscall hook 以避免重启 zygote 时 32 位进程崩溃。
由于是 late-load，Zygisk / LSPosed 通过 Atoll 的模块页手动引导（合并模块、起 `zygiskd`、`kill -9 zygote64`）。

完整偏移、推导和调试记录见 [`docs/11-lsp-chain.md`](docs/11-lsp-chain.md)。

## 限制与注意

- **临时性**：cred、SELinux、keyring 改动与内核模块都在内存中，重启后失效；每次开机需重新执行交接，Zygisk / LSPosed 注入也需重新引导。
- **同款设备可用性**：
  - 同型号且**内核构建一致**（`4.14.190-perf #5`、Android 11）→ 可直接复用；KASLR 每次开机随机不影响，补丁与签名按当前 `kbase` 运行时重算。
  - 同型号但内核小版本 / 构建号不同 → `manager/bakasu/syms_runtime.txt` 的符号偏移及 `exploit/src/devices/sh04l/offsets.h` 会变化，需重新导出符号表并重编 `.ko`。
  - 其他机型或内核 → 需另行移植漏洞偏移与 4.14 兼容补丁。
- **签名密钥**：`manager/apk/assets/modsign.key` 是随 APK 分发的公开研究用演示密钥，不构成安全边界；面向他人分发时应在每台设备首次运行时独立生成密钥对。
- **合规**：仅供自有设备的安全研究，请勿用于他人设备。

## 出处与许可

- kgsl 泄漏源自 [github/securitylab](https://github.com/github/securitylab)（MIT）
- GhostLock 机制参考 [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia)（Apache-2.0）
- SH-04L 移植参考 [BaicaiD/Star-sh04l](https://github.com/BaicaiD/Star-sh04l)（GPL-3.0）
- 本仓库为研究记录，许可见 [`LICENSE`](LICENSE)

## 致谢

感谢以下开源项目与作者（按本方案依赖顺序）：

- [Kagerou · hsh114514](https://github.com/hsh114514/Kagerou) — 免 PC 设备端 ELF 补丁、内核模块签名与 late-load 模块引导思路
- [Baka-SU/BakaSU](https://github.com/Baka-SU/BakaSU) 与 [KernelSU](https://github.com/tiann/KernelSU) — 内核态 root 框架与 supercall
- [Shizuku · RikkaApps](https://github.com/RikkaApps/Shizuku) — 用户态 shell 特权通道
- [LSPrivilege · LSPosed](https://github.com/LSPosed/LSPrivilege) — UserService 授权机制参考
- [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext) 与 [LSPosed](https://github.com/LSPosed/LSPosed) — Zygisk 注入与模块框架
- [Magisk · topjohnwu](https://github.com/topjohnwu/Magisk) — `magiskpolicy` / sepolicy 规则工具
