<p align="center">
  <img src="https://raw.githubusercontent.com/BaicaiD/Sharp_R3_SH_04L-Root/main/docs/assets/atoll-banner.svg" alt="Atoll — AQUOS R3 (SH-04L) Temporary Root & BakaSU Handoff" width="100%">
</p>

<div align="center">

**不解锁、不刷写、不改动系统分区 —— 在内存中完成内核提权，并将 su 授权交接给 BakaSU。**

![status](https://img.shields.io/badge/status-stable-475A2D?style=for-the-badge)
![kernel](https://img.shields.io/badge/kernel-4.14.190--perf%20%235-6E8B45?style=for-the-badge)
![android](https://img.shields.io/badge/Android-11-3DDC84?style=for-the-badge&logo=android&logoColor=white)
![lsposed](https://img.shields.io/badge/Zygisk-LSPosed-2E3B1B?style=for-the-badge)
![volatile](https://img.shields.io/badge/重启-自动恢复原状-B06000?style=for-the-badge)

`这是什么` · `快速开始` · `原理` · `限制与注意` · `出处与许可` · `致谢`

</div>

---

## 这是什么

**Atoll** 是一套面向 **AQUOS R3 / Sharp SH-04L（SM8150，Android 11，`4.14.190-perf #5`）** 的临时 Root 与授权交接方案。

设备在 **bootloader 已锁、dm-verity 保护 `/system`** 的前提下，利用内核漏洞在内存中取得 `uid=0`，打开内核密钥环并加载自签名的 **BakaSU（KernelSU 4.14 兼容 LKM）**，随后把 su 授权与模块管理完整移交给 BakaSU。全部改动仅存在于内存，重启即恢复原状。

| 能力 | 实现方式 | 结果 |
| :--- | :--- | :--- |
| **免 PC 一键交接** | Atoll APK 通过 Shizuku 通道执行漏洞链，设备端完成 ELF 补丁与 PKCS#7 签名 | 点一次按钮即可完成提权 → `insmod` → `ksud install` |
| **内核态授权** | BakaSU 4.14 兼容补丁：`task_pt_regs` syscall ABI、supercall、tracepoint、SELinux 域与 allowlist | `/system/bin/su -c id` 返回 `u:r:ksu:s0`，SELinux 保持 `Enforcing` |
| **模块生态** | late-load 手动引导：合并 `modules_update`、启动 `zygiskd`、重建 zygote | ZygiskNext + LSPosed / Xposed 模块可用 |
| **零持久化** | 不解锁、不刷 boot、不挂载 `/system` | 重启后所有内核与用户态改动自动消失 |

<details>
<summary><b>仓库结构</b> —— 点击查看主要目录</summary>

| 路径 | 说明 |
| :--- | :--- |
| `exploit/` · `bin/lsp_gl_arm64` | 内核提权链源码与预编译 arm64 可执行文件 |
| `manager/LSPRootManager.apk` | Atoll 管理器（应用名 Atoll）：一键交接、模块管理、独立日志与关于页 |
| `manager/apk/` | Atoll 完整构建输入：`build.sh`、Manifest / AIDL / Java / 资源 / `assets/` |
| `manager/native/` | `keyadd`、`ksu_exec` 等原生工具源码 |
| `manager/bakasu/` | BakaSU 4.14 兼容补丁 `sh04l-4.14.patch`、精确符号表、设备端补丁签名与交接脚本 |
| `docs/11-lsp-chain.md` | 漏洞链偏移推导与调试记录 |
| `docs/debloat/` | SH-04L 预装可逆精简清单、风险分级与一键停用/恢复脚本 |
| `boot_dump/` | 从本机提取的 `boot_a` 分区（image / kernel / ramdisk） |
| `old` 分支 | 早期探索路线的完整归档（GhostLock / KernelSnitch / pselect / CVE-2026-64560 评估） |

</details>

---

## 快速开始

### 方式 A · Atoll 管理器（推荐，免 PC）

1. 安装并启动 [Shizuku](https://github.com/RikkaApps/Shizuku)，授予 Atoll 权限。
2. 安装 [`manager/LSPRootManager.apk`](manager/LSPRootManager.apk)，打开后点击 **「提权并交接给 BakaSU」**。
3. 看到 **「提权交接成功 · BakaSU 已接管」** 即完成。若需 Zygisk / LSPosed：在「模块管理」合并更新，再点 **「引导 LSPosed」**。
4. 验证授权状态：

```bash
adb shell /system/bin/su -c id     # uid=0(root) gid=0(root) ... context=u:r:ksu:s0
adb shell getenforce                # Enforcing
```

> [!TIP]
> 每次开机只需重复第 1–3 步；装完模块后的激活步骤见 [装完模块后如何操作](#装完模块后如何操作late-load-必读)。KASLR 基址在运行时自动探测，无需手动配置。

### 方式 B · adb 命令行

```bash
adb push bin/lsp_gl_arm64 /data/local/tmp/lsp_gl
adb shell 'chmod 755 /data/local/tmp/lsp_gl; cd /data/local/tmp && \
  LSPRIV_PERMISSIVE=1 LSP_KEYRING_OPEN=1 ./lsp_gl --lsp'
```

<details>
<summary><b>环境变量说明</b></summary>

| 变量 | 作用 |
| :--- | :--- |
| `LSPRIV_PERMISSIVE=1` | 内存关闭 SELinux enforcing（重启恢复） |
| `LSP_EXEC_SHELL=1` / `LSP_EXEC_CMD='<cmd>'` | root 后执行 shell 或指定命令 |
| `LSP_KEYRING_OPEN=1` | 打开 `builtin_trusted_keys`，允许注入自签证书加载自编 `.ko` |
| `LSP_KASLR_BASE`（输出） | 透传本次开机 `kaslr_base=0x…` 给交接子进程 |

</details>

### 方式 C · 从源码构建 Atoll

构建输入全部位于 `manager/apk/`（含 `build.sh`、Java / AIDL / 资源与 `assets/` 运行期组件），原生工具源码位于 `manager/native/`。在 Linux x86_64 构建机准备 **JDK 17**、Android build-tools（`aapt2` / `aidl` / `d8` / `zipalign` / `apksigner`）、**NDK r25c** 与 Shizuku API jar 后，按 [`manager/apk/build.sh`](manager/apk/build.sh) 顶部注释配置工具路径并执行，产物输出为 `manager/LSPRootManager.apk`。

---

## 原理

1. **内核提权**：futex PI UAF 构造内核栈载体，经 `rb_erase` 受控写获得 configfs 任意读写，最终改写自身 `cred` 拿到 `uid=0`。
2. **签名与加载**：打开 `builtin_trusted_keys` 权限后注入自签证书；按当前 `kaslr_base` 对 `.ko` 做符号绝对化与 PKCS#7/SHA-512 签名，再 `insmod`。
3. **4.14 适配**：补齐 syscall ABI、supercall、tracepoint、SELinux domain 与 allowlist；在 `< 4.17` 禁用不兼容的 32 位 compat syscall hook（否则重启 zygote 时 32 位进程会在 bionic linker 阶段 `ENOSYS` 崩溃）。
4. **late-load 引导**：内核模块晚于 zygote 加载，因此由 Atoll 手动合并模块、启动 `zygiskd` 并重启 `zygote64` 以完成 Zygisk 注入。

<details>
<summary><b>提权链细节</b></summary>

```text
FUTEX_CMP_REQUEUE_PI → -EDEADLK（rt_waiter 悬空 UAF）
  → rt_sigreturn 把 0x200B vregs 拷进内核栈，覆盖 do_futex 的 rt_waiter
  → sched_setattr 触发 rt_mutex_adjust_prio_chain
  → rb_erase 受控写：*(ashmem_misc.fops) = 栈上 fake fops
  → configfs 读写 = 内核任意读写 → 遍历 task 链表改自身 cred → uid=0
```

完整偏移、推导与调试记录见 [`docs/11-lsp-chain.md`](docs/11-lsp-chain.md)。

</details>

---

## 限制与注意

> [!WARNING]
> **这是临时 Root。** cred、SELinux、keyring 改动与内核模块全部驻留内存，重启后自动失效；每次开机需重新执行交接，Zygisk / LSPosed 也需重新引导。

> [!IMPORTANT]
> **仅供自有设备的安全研究使用**，请勿用于他人设备。

### 装完模块后如何操作（late-load 必读）

内核模块是在 zygote 启动**之后**才 `insmod` 的（late-load），因此 `ksud` 的 `post-fs-data` / `service.sh` 不会自动执行，ZygiskNext 的 sepolicy 规则与注入时机都会错过。只完成「提权并交接给 BakaSU」时，su 授权已生效，但 **LSPosed 仍会显示未激活**——这是正常现象，按下面顺序补齐即可：

1. 启动 Shizuku 并授权 Atoll（重启后 Shizuku 会断开）。
2. 打开 Atoll → 点 **「提权并交接给 BakaSU」**，等待「提权交接成功 · BakaSU 已接管」。
3. 在 BakaSU Manager 中刷入模块 ZIP（如 ZygiskNext、LSPosed 或其他模块）。
4. 回到 Atoll →「模块管理」→ 点 **「合并 modules_update」**，把新装/更新的模块合入 `/data/adb/modules`。
5. 点 **「引导 LSPosed」**（一次完成 4.14 兼容 sepolicy、`zygiskd`、`lspd` 与 `zygote64` 重启）；仅安装 Zygisk 类模块时可点 **「引导 Zygisk」**。
6. 打开 LSPosed Manager 确认显示 **「已激活」**，在「模块」页勾选要启用的模块，并强制停止对应目标 App 使其重新加载。

> [!NOTE]
> **速记**：每次开机重复第 1、2、5 步；只增删普通 systemless 模块时做第 4 步；凡涉及 Zygisk / LSPosed 必须做第 5 步。

### 同款设备可用性

**不能保证所有 SH-04L 都能用，只保证构建完全一致的设备可以直接使用。** 型号相同不等于固件相同，关键看内核镜像与漏洞入口是否一致。

| 目标设备 / 内核 | 可用性 | 所需操作 |
| :--- | :--- | :--- |
| SH-04L，**构建完全一致**（`03.00.01` / `4.14.190-perf #5`，编译于 `2021-04-26`） | **直接可用** | 运行 Atoll 即可；KASLR 每次开机随机不影响，符号绝对化与签名按当前 `kbase` 运行时重算 |
| SH-04L，但 OTA 过或内核构建号不同 | **需重新适配** | 先确认漏洞入口仍在，再重新导出 `manager/bakasu/syms_runtime.txt` 的符号偏移，核对 `exploit/src/devices/sh04l/offsets.h`，并重编 `.ko` |
| 其他机型或内核版本 | **不可用 / 需移植** | 需另行移植漏洞偏移、task 偏移与 4.14 兼容补丁 |

换机前先用三条命令自查，全部对得上才可直接用：

```bash
adb shell getprop ro.build.fingerprint   # DOCOMO/SH-04L/SH-04L:11/S2351/03.00.01:user/release-keys
adb shell uname -a                       # 4.14.190-perf #5 SMP PREEMPT Mon Apr 26 05:07:29 JST 2021
adb shell getprop ro.build.version.incremental
```

- **全部对得上**：223 个内核符号偏移与 `task` / `cred` 结构偏移都来自同一份内核镜像，可直接运行 Atoll；KASLR 每次开机随机不影响，符号绝对化与签名按当前 `kbase` 运行时重算。
- **OTA 过或内核构建号不同**：符号与 task 偏移会变，futex / kgsl 漏洞也可能已被安全补丁修复；需先验证提权链，再重新导出 `syms_runtime.txt`、核对 `offsets.h` 并重编 `.ko`。
- **其他机型**：内存布局与偏移都不同，需另行移植漏洞偏移与 4.14 兼容补丁。

### 其他注意

- **签名密钥**：`manager/apk/assets/modsign.key` 是随 APK 分发的公开研究用演示密钥，仅用于设备端签名链路，**不构成任何安全边界**；面向他人分发时应在首次运行时为每台设备独立生成密钥对。
- **32 位兼容**：4.14 上主动禁用 compat syscall hook，因此 32 位进程走原生内核路径；su、ksud、Atoll 均为 64 位，授权链路不受影响。

---

## 出处与许可

- kgsl 泄漏研究源自 [github/securitylab](https://github.com/github/securitylab)（MIT）
- GhostLock 机制参考 [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia)（Apache-2.0）
- SH-04L 移植参考 [BaicaiD/Star-sh04l](https://github.com/BaicaiD/Star-sh04l)（GPL-3.0）
- 本仓库为研究记录，许可见 [`LICENSE`](LICENSE)

## 致谢

感谢以下开源项目与作者（按本方案依赖顺序）：

| 项目 | 作者 / 组织 | 贡献 |
| :--- | :--- | :--- |
| [Kagerou](https://github.com/hsh114514/Kagerou) | hsh114514 | 免 PC 设备端 ELF 补丁、内核模块签名与 late-load 模块引导思路 |
| [Baka-SU](https://github.com/Baka-SU/BakaSU) · [KernelSU](https://github.com/tiann/KernelSU) | Baka-SU / tiann | 内核态 root 框架、supercall 与授权体系 |
| [Shizuku](https://github.com/RikkaApps/Shizuku) | RikkaApps | 用户态 shell 特权通道 |
| [LSPrivilege](https://github.com/LSPosed/LSPrivilege) | LSPosed | UserService 授权机制参考 |
| [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext) · [LSPosed](https://github.com/LSPosed/LSPosed) | Dr-TSNG / LSPosed | Zygisk 注入与模块框架 |
| [Magisk](https://github.com/topjohnwu/Magisk) | topjohnwu | `magiskpolicy` / sepolicy 规则工具 |

---

<p align="center">
  <sub>Atoll · AQUOS R3 (SH-04L) · Security Research · <a href="https://github.com/BaicaiD/Sharp_R3_SH_04L-Root">GitHub</a></sub>
</p>
