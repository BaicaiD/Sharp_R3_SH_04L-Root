# SH-04L 已确定数据表（2026-12-14 复核）

> 只列**跑通并验证过**的东西；未验证/已证伪的分开列。
> 全部可用 `audit/probe/` 里的探针复现。设备：AQUOS R3 SH-04L（docomo），uid 2000，SELinux Enforcing，未 root。

## 本次复核（2026-12-14 12:2x，真机）

| 项 | 结果 |
|---|---|
| kgsl 泄漏 | `0xffffff9de81a9a98` ⇒ slide `0x1ddea00000`（2 MiB 对齐: True），attempt 4 |
| KernelSnitch `--leak-only` | `mm=0xfffffff2a621bb80`、`slab_base=0xfffffff2a6218000`、`attempt=1`；`0xbb80-0x8000=0x3b80=17×0x380` 自洽 |
| 触发探针 | `CMP_REQUEUE_PI=-1/errno 35`；waiter `errno 110` |
| 对照（不画栈/不触发） | `SURVIVED` |
| 设备身份 | `4.14.190-perf #5 Apr 26 2021`、`clang 10.0.7`、Enforcing、uid 2000 |

## 0. 设备与环境（实测）

| 项 | 值 | 来源 |
|---|---|---|
| 内核 | `Linux 4.14.190-perf #5 SMP PREEMPT Mon Apr 26 05:07:29 JST 2021` | `/proc/version` |
| 编译器 | `clang 10.0.7 for Android NDK` + `GNU ld (binutils-2.27-bd24d23f) 2.27.0` | `/proc/version` |
| build host | `build@TG691027`（808SH 是 `sharp@TG832611`，Mar 17 2021） | `/proc/version` + 808SH 镜像 strings |
| Android | 11 / SELinux **Enforcing** / `u:r:shell:s0` | `getenforce`、`id` |
| 权限 | `uid=2000(shell)`，无 CAP | `id` |
| `/dev/kgsl-3d0` | 0666，shell 可开 | 实测 |

## 1. 泄漏与符号（已验证）

| 数据 | 值 | 证据 |
|---|---|---|
| kgsl 泄漏锚点 | `kgsl_syncsource_fence_ops` = `_text + 0x172a298`（808SH 符号表） | 仓库 `tools/find_kallsyms.py` |
| SH-04L 相对 808SH 的符号差 | `IMAGE_DELTA = -0x800` | 多次泄漏残差恒为 `0x…ff800`，`+0x800` 后 2 MiB 对齐 |
| slide 实例 | `0x826600000`、`0x1660c00000`、`0x160e200000`、`0x1f90c00000` … | 每次开机现取，全部 2 MiB 对齐 |
| `_text` | `0xffffff8008080000` | 808SH `kernel.elf` |
| 符号总数 | 125,751 | `nm` |
| 关键符号偏移 | `init_task 0x259cb80`、`init_cred 0x25ade40`、`selinux_state 0x2822308`、`empty_zero_page 0x27e1000`、`inet6_protos 0x259b380` | `nm` 核对 |
| `selinux_state` 布局 | `bool disabled; bool enforcing;` ⇒ **enforcing 在 +1** | 源码 + `SECURITY_SELINUX_DEVELOP=y` |

## 2. 结构体偏移（已验证，两处来源一致）

| 结构 | 偏移 | 证据 |
|---|---|---|
| `task_struct.pi_blocked_on` | `0x8e8` | 反汇编 `rt_mutex_adjust_pi`: `ldr x8,[x19,#2280]` |
| `task_struct.prio` | `0xa8` | 同上 `ldr w9,[x19,#168]` |
| `rt_mutex_waiter` | `tree 0x00 / pi_tree 0x18 / task 0x30 / lock 0x38 / prio 0x40 / deadline 0x48`，size **0x50** | `rtmutex_common.h` + 反汇编 |
| `rt_mutex`（4.14） | `wait_lock 0x00 / waiters.rb_node 0x08 / rb_leftmost 0x10 / owner 0x18` | 源码 + `[x0+0x18]=owner` 反汇编 |

## 3. 漏洞与触发（已验证）

| 项 | 结论 | 证据 |
|---|---|---|
| CVE | `CVE-2026-43499`（GhostLock），`remove_waiter()` 用 `current` 而非 `waiter->task` | 上游公告 + 本机二进制 `str xzr,[x20,#2280]`（x20=current） |
| 影响面 | `2.6.39-rc1 … 7.1-rc1`，本机命中（`CONFIG_FUTEX_PI=y`） | config + 实测 |
| 三 futex 拓扑 | waiter 持 `f_pi_chain` → 等 `f_wait`(→`f_pi_target`)；owner 持 `f_pi_target` → 等 `f_pi_chain` | 实测通过 |
| `FUTEX_CMP_REQUEUE_PI` | `-1 / errno 35 (EDEADLK)` | 3+ 次复现 |
| waiter 返回 | `-1 / errno 110 (ETIMEDOUT)`，走 `handle_early_requeue_pi_wakeup` → `out_put_keys`，**不做 cleanup** | 真机 + `futex.c:3010/3136` |
| 悬空 `pi_blocked_on` | **真实存在**：不画栈、只交替 nice 打 `sched_setattr` ⇒ 内核 panic | 真机对照实验 |
| 任一 PI 链遍历都会踩到 | 把 `sched_setattr` 打到 **owner** 线程同样 panic | 真机对照实验 |
| `futex_wake()` 不能唤醒该 waiter | `FUTEX_WAKE` 返回 `-EINVAL`（`q->rt_waiter` 非空直接 break） | `futex.c` + 真机 |
| 固定 nice 的 `sched_setattr` | **空转**：`__sched_setscheduler()` policy+nice 未变时 `return 0`，到不了 `rt_mutex_adjust_pi` | `sched/core.c:4442` |

## 4. 栈几何（源码层三方一致，**真机未验证**）

| 量 | 808SH ELF (clang 10.0.7) | 重建 clang 10.0.6 + kars | 重建 clang 9.0.8 + kars |
|---|---|---|---|
| `sys_futex` 帧 | 0x70 | 0x70 | 0x70 |
| `do_futex` 帧 | 0x1f0（`x29=sp+0x190`） | 0x200（`x29=sp+0x60`） | 0x220（`x29=sp+0x190`） |
| waiter 表达式 | `x29-0xc0` | `x29-0xc0` | `sp+0x100` |
| **waiter 相对 T** | **T-0x190** | **T-0x190** | **T-0x190** |
| `___sys_sendmsg` 帧 | 0x190（`x29=sp+0x140`） | **0x190（同）** | — |
| `address` | `x29-0x88` = **T-0x168** | 同 | — |
| `iovstack` | `sp+0x38` = **T-0x1e8** | 同 | — |

> ⚠️ 这是**纸面结论**：按它在真机上画，`waiter->prio` 的相等判定（画 120 / 139、policy 切换）全部失败，
> 说明真机与这份布局至少有一处不同。**未定案。**

## 5. 载体能力边界（已核实）

| 载体 | 可控区间 | 能否覆盖 waiter `[T-0x190,T-0x140)` |
|---|---|---|
| `sendmsg` | `[T-0x1e8, T-0xe9]` | ✅ 纸面覆盖 |
| `sendmmsg` | `[T-0x2c8, T-0x1c9]` | 只覆盖更深侧，够不到 |
| `pselect`(nfds=320) | `[T-0x210, T-0x198)` | ❌ 差 8 字节，零重叠 |
| `ioctl(/dev/kgsl-3d0)` | `~T-0x1d0`，约 0x30 B | ❌ |

## 6. KernelSnitch（已验证可用）

```
[*] KernelSnitch VALIDATED mm=ffffffd38ed93b80 order=3 stride=0x380 hash=2048 (0.61s)
[*] prepare_kernel_page ok attempt=2
```
- `0x3b80 = 17 × 0x380` 自洽；`--leak-only` 可重复。
- **能力边界**：`futex_hash(用户地址, mm)` 里唯一内核变量是 `mm` ⇒ 只能泄 `current->mm` 与它所在 slab 页基址，**不能**泄 kmalloc 页/`msg_msg`，也不是任意读。

## 7. CVE-2022-25664 的能力边界（已核实）

| 能给 | 不能给 |
|---|---|
| `.rodata` 里 `kgsl_syncsource_fence_ops` 地址（⇒ slide） | 任意读 |
| 一个 `dma_fence` 堆对象地址 | 内核栈地址 / `T` |
| — | 代码布局（帧大小）⇒ **推不出 `K`** |

## 8. 已证伪（不要再按这些做）

| 断言 | 证伪方式 |
|---|---|
| `[550]`（`task_has_pi_waiters`/`task_top_pi_waiter`）是"写不出来"的墙 | `orig_waiter=NULL` ⇒ `cbz x27` 跳过整段 |
| `owner` 必须是可控 `fake_task` | 同上；该前提不成立 |
| `p->pi_blocked_on == NULL`，链第一行就 return | 对照实验：不画栈也会 panic |
| `sched_setattr` 路线走不通 | 真因是固定 nice 空转 + 几何不匹配 |
| waiter 在 requeue 线程（`futex_requeue`）栈上 | `futex_requeue` 无 `rt_waiter` 局部变量，用 `this->rt_waiter` |
| `pselect` 能覆盖 waiter | 120 B vs 0x50 B，零重叠 |
| "pselect success=1 ⇒ 载体打通" | 只证明 `select()` 返回 0 |
| `enforcing` 在 `selinux_state+0` | 源码是 +1 |
| `waiter_compact=0` | 4.14 是 0x50 布局，应为 1 |
| `posix_timers_cache` 的 k_itimer 在 exec 后残留悬空 `it.cpu.entry` | **证伪（2026-12-14）**：`__exit_signal()` 里 `posix_cpu_timers_exit_group()` 会 `cleanup_timers(sig->cpu_timers)` 把节点 `list_del_init` 掉；`posix_cpu_timer_del` 跳过 `list_del` 已无害，`WARN_ON_ONCE(!list_empty())` 也不触发 |
| `arm_timer()` 可以当 UAF 遍历触发器 | 遍历路径成立，但链表是空的，**无目标可打**；真机 4800 次 kmalloc-256 分配 + 600 次遍历零事件 |
| `kmem_cache_create("posix_timers_cache", 240, 0, SLAB_PANIC, NULL)` 并入 kmalloc-256 | 成立（无 `SLAB_ACCOUNT` + `CONFIG_SLAB_MERGE_DEFAULT=y`），喷法与 cache 同一对象 |

## 9. 一句话给"换 CVE"用

**已经白拿到的能力**：KASLR slide（kgsl，稳定）、`current->mm` + slab 页基址（KernelSnitch，0.6 s）、
一份可复现的 `-EDEADLK` 触发、以及"`pi_blocked_on` 悬空会被 `sched_setattr` 走到"的真机证据。
**没有的能力**：任意读、任意写、已知地址的可控对象、设备真实栈偏移。
换别的 CVE 时，优先补的是**任意读**或**已知地址可控对象**——这两个任意一个到手，GhostLock 这条链就能自己走完。
