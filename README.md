<div align="center">

# 🔓 Sharp R3 SH-04L 提权方案

**AQUOS R3 (SH-04L) 内核提权研究 · CVE-2026-43499 · 已真机 root（uid=0）**

![kernel](https://img.shields.io/badge/kernel-4.14.190--perf%20%235-0F9D58)
![android](https://img.shields.io/badge/Android-11-3DDC84?logo=android&logoColor=white)
![root](https://img.shields.io/badge/root-✅%20uid%3D0-3DDC84)
![persist](https://img.shields.io/badge/重启-自动恢复原状-EA4335)

</div>

---

## 这是什么

在 **bootloader 已锁、SELinux enforcing** 的日版 AQUOS R3（SH-04L，SM8150 / msm-4.14）上，
用内核漏洞拿到**临时 root**：不改 boot、不解锁、不刷机，重启一切恢复。

三层成果：

| 层 | 内容 | 状态 |
|---|---|---|
| **exploit** | `lsp_gl --lsp`：futex PI UAF → sigreturn 栈载体 → rb_erase 写原语 → configfs 任意读写 → cred 提权 | ✅ 真机验证 |
| **管理器 APK** | `manager/LSPRootManager.apk`：Shizuku 一键提权 + 用户态 `su` 白名单授权（免 PC） | ✅ 真机验证 |
| **BakaSU LKM** | `manager/bakasu/`：Kagerou 模式 insmod 内核模块，让 BakaSU 管理器接管 | ⏳ 编译/签名已通，差最后一步（见其 README） |

## 快速开始

**方式 A：APK（推荐，免 PC）**
安装 `manager/LSPRootManager.apk` → 启动 Shizuku 并授权 → 点「⚡ 一键提权」。
之后 `adb shell /data/local/tmp/lspd/su -c id` 即 root。详见 [manager/README.md](manager/README.md)。

**方式 B：adb 命令行**

```bash
adb push bin/lsp_gl_arm64 /data/local/tmp/lsp_gl && adb shell chmod 755 /data/local/tmp/lsp_gl
adb shell 'cd /data/local/tmp && LSPRIV_PERMISSIVE=1 ./lsp_gl --lsp'   # root + SELinux permissive
```

常用环境变量（完整列表见 [exploit/README.md](exploit/README.md)）：

| 变量 | 作用 |
|---|---|
| `LSPRIV_PERMISSIVE=1` | 内存写 0 关 SELinux enforcing（重启恢复） |
| `LSP_EXEC_SHELL=1` / `LSP_EXEC_CMD='<cmd>'` | root 后执行 shell / 指定命令（拉起 lspd 用后者） |
| `LSP_KEYRING_OPEN=1` | 清 builtin keyring 限制，为 insmod 自签模块开路（BakaSU 路线） |

## 原理（一句话版）

```
FUTEX_CMP_REQUEUE_PI → -EDEADLK（rt_waiter 悬空 UAF）
  → rt_sigreturn 把 0x200B vregs 拷进内核栈，盖住 waiter（fake rt_mutex/waiter 全在栈上）
  → sched_setattr 触发优先级链 → rb_erase 把 ashmem_misc.fops 改指向 holder 栈上 fake fops
  → configfs 读写 = 内核任意读写 → 遍历 task 链表改自己 cred → uid=0
```

偏移表、推导过程、调试方法与踩坑记录：**[docs/11-lsp-chain.md](docs/11-lsp-chain.md)**（新链权威文档）。
走不通的路线（旧 ghostlock 链 / KernelSnitch / pselect 载体等）完整归档在 **`old` 分支**。

## 仓库结构

```
├── bin/                  lsp_gl_arm64（新链）+ lspd / su / lspctl（用户态 root 组件）
├── exploit/src/          源码：core/lsp.c ★ 新链；devices/sh04l/target.h 偏移常量
├── manager/              ★ APK 管理器 + 原生组件 + 无 Gradle 构建链
│   └── bakasu/           ★ BakaSU LKM 适配（4.14 补丁 / 模块 / 签名工具 / 进度档案）
├── boot_dump/            用 root 提取的 boot_a（img / kernel / ramdisk + MD5）
├── docs/                 11-lsp-chain.md ★ 新链权威文档（旧路线档案在 old 分支）
├── leak/ tools/          kgsl 泄漏独立工具（CVE-2022-25664）/ kallsyms 解析
```

## 限制与注意

- **临时性**：cred / SELinux / keyring 改动全在内存，重启恢复；每 boot 建议只跑一次 exploit。
- root 进程仍在 `u:r:shell:s0` 域；需要完整能力时加 `LSPRIV_PERMISSIVE=1`。
- BakaSU 路线当前卡点与下一步：[manager/bakasu/README.md](manager/bakasu/README.md) §6。
- **仅供自有设备的安全研究**，请勿用于他人设备。

## 出处与许可

kgsl 泄漏源自 [github/securitylab](https://github.com/github/securitylab)（MIT）；
GhostLock 机制参考 [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia)（Apache-2.0）；
SH-04L 移植见 [BaicaiD/Star-sh04l](https://github.com/BaicaiD/Star-sh04l)（GPL-3.0）。
本仓库为研究记录，见 `LICENSE`。