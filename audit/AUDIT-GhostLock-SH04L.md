# Sharp_R3_SH_04L-Root 逐点复核报告

> 复核时间：2026-12-14
> 复核对象：`https://github.com/BaicaiD/Sharp_R3_SH_04L-Root`（本地 clone：`_repo/`）
> 证据来源（全部可复现，不是推断）：
> - `ricewine@192.168.159.128:~/sym/kernel.elf`（47,928,582 B，125,751 符号，**同一 4.14.190 构建**）
> - `~/sh04l_work/SH-04L_030000/LINUX/android/kernel/msm-4.14`（含 `.config`、`rtmutex.c`、`rtmutex_common.h`、`futex.c`、`net/socket.c`、`fs/read_write.c`、`fs/select.c`）
> - `D:\Google\Sharp\sh04l-running.config`（设备运行态配置，6211 行）
> - 上游权威材料：CVE-2026-43499 公告、NebuSec IonStack part II 全文、LTP reproducer 描述

---

## 0. 结论摘要（先看这段）

**数据与几何部分基本全对，可以放心用；卡点不在"页"，也不在 `[550]`。**

我把"写原语"拆成 4 个必要条件逐一核对，结论是：

| 必要条件 | 项目现状 | 复核结论 |
|---|---|---|
| ① 触发链真的产生悬空 `pi_blocked_on` | 日志里 EAGAIN，随后改口"载体链路全通" | ✅ **已实测闭环**：真机 `CMP_REQUEUE_PI=-1/EDEADLK`，且对照实验证明悬空指针会被 `sched_setattr` 走到并 panic（§10.1/§10.2） |
| ② 命中 `rt_mutex_adjust_prio_chain` 的写入点 | 认为卡在 `[550]` 早退 + 缺可控 `fake_task` | ❌ **前提错误**：`sched_setattr` 路径 `top_waiter==NULL`，`[550]` 整段被跳过（有反汇编证据） |
| ③ 栈载体能放下一个合法 `rt_mutex_waiter` | 认为 sendmsg 覆盖 waiter、`iov[7]` 控 `pi_tree` | ⚠️ **覆盖范围对，但 qword 自由度被 iovec 校验吃掉**：`tree_entry` 三件套只能落成 `{小整数, 用户指针/NULL, 小整数}` |
| ④ 写出的值可控 | 认为 `rb_erase` 给"任意地址写任意值" | ❌ 在 sendmsg 载体下**只能写进一个固定值 `T-0x190`**（enqueue 覆盖了 erase 的零写），拿不到任意值 |

所以"卡在写原语"的真实原因是：**为一个不存在的约束（`[550]`／页）做了大量正确但无关的工作，而真正的约束（伪 waiter 的 `tree_entry.rb_right` 必须是内核指针）一次都没测量过。**

一句话：`KernelSnitch`/页/`fake_task` 是"为了过 `[550]`"，而 `[550]` 在你选的入口根本不执行。

---

## 1. 逐条核验表

图例：✅ 复核通过 ｜ ⚠️ 部分对/表述需修正 ｜ ❌ 错误（会把人带偏）

### 1.1 数据层（符号、偏移、KASLR）

| # | 项目断言 | 结论 | 证据 |
|---|---|:--:|---|
| 1 | `CVE-2022-25664`（kgsl fence 泄漏）可拿 KASLR slide | ✅ | 真实 CVE（GitHub Security Lab / Man Yue Mo）；项目 6 次开机数据内部自洽：`raw = leaked-(base+0x172a298)` 六次全为 `0x…ff800`，`+0x800` 后 6/6 满足 2 MiB 对齐 |
| 2 | `_text = 0xffffff8008080000`，125,751 符号 | ✅ | 本地 `kernel.elf` nm 可直接解析，符号数一致 |
| 3 | `init_task = 0x259cb80` / `init_cred = 0x25ade40` | ✅ | `nm kernel.elf`：`ffffff800a61cb80` / `ffffff800a62de40`，减 base 完全相等 |
| 4 | `selinux_state`（项目叫 `selinux_enforcing`）= `0x2822308` | ✅ 偏移对，**字段偏移说法互相矛盾** | nm 命中 `ffffff800a8a2308`；但源码 `struct selinux_state { bool disabled; #ifdef DEVELOP bool enforcing; … }` + 配置 `SECURITY_SELINUX_DEVELOP=y` ⇒ **`enforcing` 在 +1**。`README.md` 写"enforcing 在 +0"（❌），`docs/06` 已改成 +1（✅）。写错一字节 = 静默失败 |
| 5 | `sizeof(mm_struct)=0x370`、`0x380` 之争 | ⚠️ 无独立证据 | 项目自己在 `README`(0x370)、`exploit/README`(0x380→0x370)、`docs/05`(0x370→0x380) 三处互相打架。只影响 KernelSnitch，不影响写原语 |
| 6 | `task_struct.pi_blocked_on = 0x8e8` | ✅ | 反汇编 `rt_mutex_adjust_pi`：`ldr x8,[x19,#2280]`（2280=0x8e8），紧随 `ldr w9,[x19,#168]`（0xa8 = prio） |
| 7 | `rt_mutex_waiter` 字段：`tree 0x00 / pi_tree 0x18 / task 0x30 / lock 0x38 / prio 0x40 / deadline 0x48`，size `0x50` | ✅ | `kernel/locking/rtmutex_common.h:27-39`（`CONFIG_DEBUG_RT_MUTEXES` 未开 ⇒ 无 debug 字段）；反汇编 `[waiter+0x38]=lock`、`[waiter+0x40]=prio` 双向命中 |

### 1.2 栈几何（项目最强的一块，实测全对）

| # | 项目断言 | 结论 | 证据（`kernel.elf` 反汇编） |
|---|---|:--:|---|
| 8 | `SyS_futex` 帧 0x70 | ✅ | `ffffff800817ae08: sub sp,sp,#0x70`；`add x29,sp,#0x20` |
| 9 | `do_futex` 帧 0x1f0，`x29=sp+0x190` | ✅ | `ffffff8008177018: sub sp,sp,#0x1f0`；`add x29,sp,#0x190` |
| 10 | **`waiter = T - 0x190`** | ✅ | `do_futex+0x129c: sub x2,x29,#0xc0` 传给 `rt_mutex_wait_proxy_lock` ⇒ waiter = x29-0xc0 = do_futex_sp+0xd0；而 do_futex_sp = T-0x70-0x1f0 ⇒ **T-0x190**。`futex_wait_requeue_pi` 被内联进 `do_futex`，`rt_waiter` 是该帧局部变量 |
| 11 | `sendmsg address[] = T-0x168` | ✅ | `SyS_sendmsg: sub sp,#0x90; add x29,sp,#0x60`；`___sys_sendmsg: sub sp,#0x190; add x29,sp,#0x140`；`sub x10,x29,#0x88` → `msg_name=&address` = T-0x168 |
| 12 | `iovstack = T-0x1e8`（8×iovec=128 B） | ✅ | `___sys_sendmsg+0x38: add x9,sp,#0x38`（sp=T-0x220）→ T-0x1e8；源码 `struct iovec iovstack[UIO_FASTIOV]` |
| 13 | 两段连续 ⇒ 可控区间 `T-0x1e8 … T-0xe9`（256 B） | ✅ | iovstack 到 T-0x169、address 从 T-0x168 起，正好接上 ⇒ 伪 waiter 的 0x50 B（T-0x190…T-0x141）**整体落在可控区间内** |

### 1.3 漏洞机制（对，但要和上游对齐）

| # | 项目断言 | 结论 | 证据 |
|---|---|:--:|---|
| 14 | CVE-2026-43499 真名 `rtmutex: Use waiter::task instead of current in remove_waiter()`，`remove_waiter()` 清的是 `current->pi_blocked_on` | ✅ | 4.14 源码 `rtmutex.c:1068` 逐字一致：`raw_spin_lock(&current->pi_lock); rt_mutex_dequeue(...); current->pi_blocked_on=NULL;`；上游影响范围 `2.6.39-rc1 … 7.1-rc1`，`4.14.190` 命中；设备 `CONFIG_FUTEX_PI=y` |
| 15 | 三 futex 死锁拓扑（waiter→f_pi_target→owner→f_pi_chain→waiter） | ✅ 拓扑对 | 项目 `main.c` 的 `waiter_thread/owner_thread` 与 LTP/NebuSec 描述一致 |
| 16 | **"`waiter` 在发起 requeue 的线程栈上（`futex_requeue` 的局部变量）"** | ❌ | `futex_requeue`（4.14）里**没有** `rt_waiter` 局部变量，它用的是 `this->rt_waiter`（`futex.c:2090`），而该指针由 **waiter 线程自己** 在 `futex_wait_requeue_pi` 里设置（`futex.c:3075` 局部变量、`3111: q.rt_waiter=&rt_waiter`，源码注释原文 "The waiter is allocated on our stack"）。⇒ 悬空指针指向 **waiter 线程自己的 do_futex 帧**。项目**代码**里确实是 waiter 线程发 sendmsg（`waiter_thread → do_pselect_fake_lock_route`），**文档 `docs/06 §3/§4` 写反了**，这条错会直接把人引向"requeue 线程覆盖自己栈"的死路 |
| 17 | "写靠 `owner` 的 `pi_waiters`（`[11]`），所以 `owner` 必须是可控 `fake_task`" | ❌ | 见 §2：`sched_setattr` 入口 `orig_waiter==NULL` ⇒ `top_waiter==NULL` ⇒ `[550]`（`task_has_pi_waiters`/`task_top_pi_waiter`）整块不执行。真正先发生的是 `[7] rt_mutex_dequeue → rb_erase_cached`（`ffffff800813bb98` 调用点） |

### 1.4 载体与写原语（真正的卡点）

| # | 项目断言 | 结论 | 证据 |
|---|---|:--:|---|
| 18 | iovec 只累加长度、不校验 `iov_base`，所以 `iov[7].iov_base` 可以放内核地址 | ⚠️ 结论对、理由错 | `fs/read_write.c:752 rw_copy_check_uvector` **逐段 `access_ok(vrfy_dir(type),buf,len)`**，内核地址 + len=0 也会失败返回 -EFAULT。**但** `copy_from_user(iov, uvector, nr_segs*16)` 在循环校验**之前** ⇒ iovstack 的字节**已经写进内核栈**了，之后的 EFAULT 不影响这次"栈写入"。所以技巧成立，但它一定返回 EFAULT —— 如果后续代码把 sendmsg 的返回值当成功判据就会误判 |
| 19 | `namelen=32` 而不是 96（96 会打坏 `msg_sys`） | ✅ 可信 | `msg_name` 缓冲只有 128 B（`sockaddr_storage`），`msg_namelen` 超过 128 会被 `move_addr_to_kernel` 截断/报错；项目也实测 96 时 consumer 不再被触发 |
| 20 | 写原语 = `rb_erase`，"任意地址写受控值" | ⚠️ 半对 | **任意地址**：是（`lock = target-8`，擦除时 `root->rb_node = child`）。**受控值**：在 sendmsg 载体下 ❌，见 §3 |
| 21 | KernelSnitch 修复（256 GiB 窗口、`stride 0x380`、`attempt=1`、`mm` 泄漏 3/3） | ✅ 与写原语无关 | 数据自洽；但换来的是"页内 `fake_task`"，而 `fake_task` 是为了过不存在的 `[550]`。它真正有价值的用途是**泄漏 slab/mm 地址**给"堆上 W0"用（NebuSec 用 CEA 顶替这件事），不是现在这个用法 |
| 22 | `PR_SET_MM_MAP`（上游回收手段）在 4.14 可用 | ❌ | 设备 `.config`：`# CONFIG_CHECKPOINT_RESTORE is not set` ⇒ `prctl_set_mm_map()` 根本不存在（nm 也搜不到）；且该接口还要 `CAP_SYS_RESOURCE`，uid 2000 没有 |
| 23 | `pselect` 载体 | ⚠️ 方向对、够不到 | `core_sys_select`：`sub sp,#0x1c0`，`stack_fds[256]` 在 `sp+0x50`。`SyS_pselect6` 帧 0xa0 ⇒ T-0x260，`stack_fds` = **T-0x210**；且 6 份 fd_set 平分 256 B，`nfds≤320` 时每份仅 40 B ⇒ 实际可用 **T-0x210 … T-0x1d0**，**差 0x40 够不到 T-0x190**。项目当初放弃 pselect 的结论对，但归因（`PSELECT_WAITER_WORD_SHIFT`/shift=-6）是错的 |

---

## 2. `[550]` 到底什么时候执行（关键反汇编）

```
rt_mutex_adjust_pi(task):                       # 唯一的 sched_setattr 入口
  ldr x8,[x19,#0x8e8]        # waiter = task->pi_blocked_on
  ldr w9,[x19,#0xa8]         # task->prio
  ldr w10,[x8,#0x40]         # waiter->prio
  cmp w10,w9 ; b.ne  →  继续   # rt_mutex_waiter_equal()：等于就 return（不写）
  ...
  bl rt_mutex_adjust_prio_chain(task, chwalk=0(MIN), orig_lock=NULL, next_lock, orig_waiter=NULL, top_task=task)

rt_mutex_adjust_prio_chain:                     # ffffff800813b890
  x24 = next_lock; x22 = orig_lock(NULL); x27 = orig_waiter(NULL); [sp,#16] = top_task
  ldr x25,[x19,#0x8e8]       # waiter = task->pi_blocked_on
  cbz x25 → out              # 无 waiter 才退出
  cbz x27 → 0x…b950          # ★ orig_waiter == NULL ⇒ 直接跳过整个 top_waiter 分支
  …                          # 该分支里才有 task_has_pi_waiters / task_top_pi_waiter（即 [550]）
```

⇒ 走 `sched_setattr` 时 **`top_waiter` 恒为 NULL，`[550]` 一次都不会执行**。项目 `README`"第 1 层：[550] 早退"、`exploit/README`"三堵墙"的第 2 条，只对 **requeue 路径**（`orig_waiter=&rt_waiter`、`chwalk=FULL`、`detect_deadlock=true` ⇒ `requeue=false`）成立，被错误地套用到了 `sched_setattr` 路径。

---

## 3. 当前载体到底能写出什么（这是"卡住"的技术根因）

伪 waiter 的 0x50 字节在 `T-0x190 … T-0x141`，sendmsg 的可控字节映射：

| waiter 字段 | 地址 | 实际落在 | 可控自由度 |
|---|---|---|---|
| `tree.__rb_parent_color` | T-0x190 | `iov[5].iov_len` | 只受 `MAX_RW_COUNT` 截断 ⇒ 实际只有 `0/1/2/3` 有意义（parent=NULL + 颜色位） |
| `tree.rb_right` | T-0x188 | `iov[6].iov_base` | **必须是用户态地址或 NULL**（`access_ok`）⇒ **放不进内核指针** |
| `tree.rb_left` | T-0x180 | `iov[6].iov_len` | ≤ `0x7ffff000` 的整数 |
| `pi_tree.__rb_parent_color` | T-0x178 | `iov[7].iov_base` | ✅ 任意 64 位（靠"校验前已拷贝"绕过） |
| `pi_tree.rb_right` | T-0x170 | `iov[7].iov_len` | 整数 |
| `pi_tree.rb_left` | T-0x168 | `name[0]` | ✅ 任意 64 位 |
| `task` / `lock` / `prio` / `deadline` | T-0x160… | `name[8..0x28]` | ✅ 任意 |

于是 `[7] rt_mutex_dequeue` 擦除的节点形状只能是 **"parent=NULL、无子节点"**：

1. `rb_erase_cached(&waiter->tree_entry, &lock->waiters)` → `__rb_change_child(node,NULL,parent=NULL,root)` ⇒ `*(target)=0`；
2. 紧接着 `rt_mutex_enqueue(lock, waiter)`（源码 `[7]` 就是 dequeue→改 prio→enqueue）⇒ 空树插入 ⇒ `*target = &waiter->tree_entry = T-0x190`，并把 `rb_leftmost` 写到 `target+8`；
3. `[9] owner==0` ⇒ `wake_up_process(top->task)`（`task=&init_task` 时安全）⇒ 干净返回。

**净效果：`*(u64*)target = T-0x190`（外加 `*(target+8)=T-0x190`）。地址随便挑，值只是"当前内核栈地址"，不是任意值。**

这就是"ret=0 但不写 / 写了也没用"的结构性原因：不是页的问题，不是 `[550]`，是 **iovec 结构决定了 `tree_entry.rb_right` 放不进内核指针**。

> 反证：NebuSec 之所以能写"受控指针"，是因为 `PR_SET_MM_MAP` 的 `user_auxv[]` 是 **连续、任意、对齐** 的 352 字节，`tree.rb_right` 直接就是 `W0` 内核地址。sendmsg 的 iovec 是 `(base,len)` 对，天然做不到这一点。

---

## 4. 目标地址约束（4.14 实测推导，照这个核对 target）

```
lock = target - 0x8
*(u32*)(target - 0x8)  == 0      # rt_mutex.wait_lock 必须读成 unlocked（qspinlock 0）
*(u64*)(target + 0x8)  == 0      # waiters.rb_leftmost（为 0 时 prerequeue_top_waiter=NULL，走安全分支）
*(u64*)(target + 0x10) == 0      # owner=NULL ⇒ [9] 立刻 return，不再走 [10]/[11]
```
另外：
- `waiter->prio (name[0x20]) != task->prio`，否则 `rt_mutex_adjust_pi` 第一行就 return（项目 `STACK_PRIO` 已在做这件事，这点是对的）；
- `waiter->task = init_task` 不是给链走用的，是给 `[9]` 的 `wake_up_process(top->task)` 兜底（注意：R3 上没有 CEA，这里必须给一个**真实 task_struct**）；
- `lock->wait_lock` 只是"读成 0"，不需要真的可锁（`raw_spin_trylock` 只有在值非 0 时才失败）。

---

## 5. 要拿到"任意值"，还缺什么（可选路线，按成本排序）

| 路线 | 做法 | 成本 | 备注 |
|---|---|---|---|
| A | 换栈载体：找在 **T-0x190** 处能放**任意 qword** 的 syscall（fd_set 之外） | 低（半天/个） | 候选：`setsockopt(IP_OPTIONS)`（内核栈 40 B 级）、`recvmsg`、`keyctl/add_key`、`ioctl`、`sched_setattr` 的 cpumask 路径。测量方法见 §6.3 |
| B | 复用 `pi_tree`（`iov[7].iov_base` 可放任意内核指针），把写入点从 `[7]` 挪到 `[11] rt_mutex_dequeue_pi` | 中 | 必须让 `owner != NULL` 且 `waiter == top_waiter` ⇒ 这正是项目原来的 `fake_task + pi_waiters` 设计，**但它必须同时满足 `[7]` 不崩**（`[7]` 的擦除形状仍是上面那个受限形状，得先想清楚冲突） |
| C | 承认固定值 `T-0x190`，找"写一个已知栈指针就够"的目标 | 低但收益低 | 栈是 NX，不能当函数指针；只能走"指针字段二次解引用"类目标，选择面很窄 |
| D | 堆上 W0：spray `msg_msg` 放伪 `rt_mutex_waiter`，地址用 KernelSnitch/mm 泄漏 + 堆风水求 | 高 | 这是 KernelSnitch 真正该服务的场景（替代 x86 的 CEA） |

---

## 6. 现在就该做的三步（可执行）

### 6.1 先把触发链钉死（最高优先级，1 小时）

代码里已有 `wait_thread_state()` 门控，但**没有断言 `CMP_REQUEUE_PI` 的返回值**。加一条硬断言：

```c
long rret = futex_op(&f_wait, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, &f_pi_target, 0);
if (rret != -1 || errno != EDEADLK) {
    pr_error("trigger NOT staged: ret=%ld errno=%d\n", rret, errno);
    exit(3);            /* EAGAIN = 代理入队根本没发生，后面全是空转 */
}
```

- `EDEADLK` 是"代理入队成功 + 环闭合 + 回滚发生"的**唯一充分证据**（LTP 也是这么断言的）；
- `EAGAIN` 时 `task_blocks_on_rt_mutex()` 没被调用过 ⇒ `pi_blocked_on` 从未被写过 ⇒ 你后面测到的"`pi_blocked_on == NULL`"是必然结果，不是"墙"；
- 顺便断言 waiter 线程确实从 `FUTEX_WAIT_REQUEUE_PI` 返回（`wret` 打印 + 超时），否则栈还没"死"。

### 6.2 用现载体打一发"固定值写"，把原语先变成既成事实

选 target = 一段**已知地址、可写、约束满足**的数据（例如 `ashmem` 相关数据的 padding，或 `empty_zero_page` 旁边自己挑的 `.bss` 空槽），跑完读回验证 `*(target)==T-0x190`。
只要这一发成立，`[7]` 通道就算打通，剩下的只是"值可控"问题（§5）。

### 6.3 测一个新载体的可覆盖区间（模板）

```bash
# 在 VM 上：拿到函数帧 + 栈缓冲偏移
K=~/sym/kernel.elf
aarch64-linux-gnu-objdump -d --start-address=0x$(nm -n $K | awk '$3=="SyS_setsockopt"{print substr($1,9)}') \
  --stop-address=… $K | head -40          # 看 sub sp / add x29
# 再跟一层：sock_setsockopt → ip_setsockopt → do_ip_setsockopt，找 40B/64B 栈缓冲的 sp 偏移
```
判据：`buffer_start ≤ T-0x190` 且 `buffer_start+size ≥ T-0x141`，且内容是**任意 qword**（不是 `(base,len)` 对）。

### 6.4 拿到原语之后（顺序照做）

1. `selinux_state + 1` 写 0（单字节，不是 +0）→ 读 `/sys/fs/selinux/enforce` 应得 0；
2. `mm_struct.owner(0x328)` → `task_struct` → `cred(0x800)` / `real_cred(0x7f8)`；`KernelSnitch` 泄漏的 mm 正好用得上；
3. `cred->security`（SELinux blob）要一起处理，否则 `u:r:shell:s0` 不变；
4. KernelSU：`CONFIG_MODULE_SIG_FORCE` 未在设备配置里出现为 y，但 LKM 路线另说，`su` daemon 更省事。

---

## 7. 文档自身的矛盾清单（会持续误导后续开发）

| 冲突点 | 位置 A | 位置 B |
|---|---|---|
| `enforcing` 在 +0 还是 +1 | `README.md`「selinux_enforcing 0x2822308 ← enforcing 在 +0」 | `docs/06`「disabled 无条件存在，enforcing 在 +1」（源码证明 B 对） |
| waiter 在谁的栈上 | `docs/06 §3/§4`「requeue 线程的 `futex_requeue` 局部变量」 | 代码 `waiter_thread → sendmsg`；4.14 源码证明在 **waiter 线程**（A 错） |
| waiter 偏移 | `README`「waiter = T-0x190」 | `sendmsg_carrier.c` 注释「waiter = T-0x2d0」；`target.h` 又按 T-0x190 算（README 对） |
| `mm_struct` 大小 | `README` 0x370 / `exploit/README` 0x370→0x380 / `docs/05` 0x380 | 三处不一致 |
| `[550]` 是不是墙 | `README`「第 1 层」、`exploit/README`「三堵墙」 | 只对 requeue 路径成立，`sched_setattr` 路径跳过（反汇编 `cbz x27`） |

建议：把"事实表"收敛成一个 `facts.md`，文档里只引用不重述；`docs/06` 的 §3/§4 必须改，否则下一个人还会去做"requeue 线程覆盖自己栈"。

---

## 8. 证据附录（可复现命令）

```bash
ssh -i /d/Google/dsh-ssh/sh04l_kbuild_key -o IdentitiesOnly=yes -o BatchMode=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null ricewine@192.168.159.128
K=~/sym/kernel.elf; O=aarch64-linux-gnu-objdump

nm -n $K | egrep ' (init_task|init_cred|selinux_state|empty_zero_page|inet6_protos|core_pattern)$'
$O -d --start-address=0xffffff800817ae08 --stop-address=0xffffff800817ae40 $K   # SyS_futex 帧
$O -d --start-address=0xffffff8008177018 --stop-address=0xffffff8008177050 $K   # do_futex 帧
$O -d --start-address=0xffffff80081782a8 --stop-address=0xffffff80081782d0 $K   # sub x2,x29,#0xc0 ⇒ waiter
$O -d --start-address=0xffffff800813b890 --stop-address=0xffffff800813b950 $K   # cbz x27 ⇒ [550] 跳过
$O -d --start-address=0xffffff800813b990 --stop-address=0xffffff800813bbb0 $K   # [7] rb_erase_cached 调用点
$O -d --start-address=0xffffff8008f77110 --stop-address=0xffffff8008f77160 $K   # msg_name=&address, iovstack
$O -d --start-address=0xffffff8008297fd8 --stop-address=0xffffff80082980a0 $K   # core_sys_select stack_fds
```

```c
/* 4.14 waiter 结构（kernel/locking/rtmutex_common.h） */
struct rt_mutex_waiter {
    struct rb_node tree_entry;      /* 0x00 */
    struct rb_node pi_tree_entry;   /* 0x18 */
    struct task_struct *task;       /* 0x30 */
    struct rt_mutex *lock;          /* 0x38 */
    int prio;                       /* 0x40 */
    u64 deadline;                   /* 0x48 */   /* size 0x50, DEBUG_RT_MUTEXES=n */
};
```

设备配置关键项（`sh04l-running.config`）：

```
CONFIG_FUTEX_PI=y
# CONFIG_DEBUG_RT_MUTEXES is not set
# CONFIG_DEBUG_SPINLOCK is not set
# CONFIG_CHECKPOINT_RESTORE is not set     ← PR_SET_MM_MAP 不存在
CONFIG_VMAP_STACK=y
CONFIG_RANDOMIZE_BASE=y
CONFIG_SECURITY_SELINUX_DEVELOP=y         ← enforcing 在 +1
```

---

## 9. 一页结论

- **可信**：kgsl 泄漏/slide、符号表、`T`/`waiter`/`address`/`iovstack` 几何、waiter 字段、`pi_blocked_on=0x8e8`、漏洞机制、三 futex 拓扑、`namelen=32`。
- **不可信**：`[550]` 是墙（只对 requeue 路径）、"owner 必须是可控 fake_task"、"waiter 在 requeue 线程栈上"、`enforcing` 在 +0、"iovec 不校验 base 所以 sendmsg 能成功"（会 EFAULT 但不影响栈写入）。
- **卡住的真因**：`tree_entry.rb_right` 被 iovec 校验限死为"用户指针/NULL"，所以 `[7]` 通道只能写出固定值 `T-0x190`；想写任意值必须换载体、或走 `pi_tree/[11]`（那就真的需要 `fake_task`，但还要同时解决 `[7]` 的受限形状）、或用堆上 W0 + 地址泄漏。

---

## 10. 真机实测（2026-12-14 02:00–02:15，已跑通/已定性）

探针源码：`_repo/audit/probe/ghost_req_probe.c`、`ghost_chain_probe2.c`（VM 上 NDK 静态编译，adb push 到 `/data/local/tmp`）。

### 10.1 触发链：成立且可重复 ✅

```
[probe] gate owner=1 waiter=1
[probe] CMP_REQUEUE_PI ret=-1 errno=35 (EDEADLK)   TRIGGER-OK
[probe] waiter WAIT_REQUEUE_PI ret=-1 errno=110 (ETIMEDOUT) -> 返回用户态
```
- 三次独立运行稳定复现；三 futex 拓扑与 LTP 描述一致。
- waiter 走的是 `handle_early_requeue_pi_wakeup()` 的"未 requeue 成功"分支（`q.key != key2`），
  直接 `goto out_put_keys`，**不做 cleanup** ⇒ `pi_blocked_on` 保持悬空（源码 `futex.c:3010-3026 / 3136-3139`）。

### 10.2 悬空指针是真实存在并且会被 `sched_setattr` 走到的 ✅（推翻项目的"三堵墙"）

对照实验（同一二进制，环境变量控制）：

| 运行 | carrier | sched_setattr | 结果 |
|---|:--:|:--:|---|
| A | 关 | 关 | SURVIVED |
| B | 关 | 开（交替 nice） | **panic / 自动重启（~30 s 回来）** |
| C | 开（伪 waiter） | 开 | panic |
| D | 开（伪 waiter） | 开 | panic |

B 这一条最关键：**完全不画栈**，只做 `CMP_REQUEUE_PI` + 交替 nice 的 `sched_setattr`，内核就挂了。
说明 `pi_blocked_on` 非空、`rt_mutex_adjust_pi → rt_mutex_adjust_prio_chain` 真的被走进去，
`docs/05 §7` 的"`p->pi_blocked_on == NULL`，第一行就 return"结论在真机上不成立。

### 10.3 顺带挖出项目 harness 的真 bug：固定 nice 的 `sched_setattr` 是空转

`kernel/sched/core.c`：

```c
	if (unlikely(policy == p->policy)) {
		if (fair_policy(policy) && attr->sched_nice != task_nice(p))
			goto change;
		...
		task_rq_unlock(rq, p, &rf);
		return 0;        /* ← policy+nice 都没变：直接返回，不调 rt_mutex_adjust_pi */
	}
change:
	...
	if (pi)
		rt_mutex_adjust_pi(p);      /* core.c:4443 */
```

项目 `consumer_thread()` 每次都传**同一个** `PSELECT_CONSUMER_NICE`：
第一次改了 nice（会走链），之后每次都在上面那个分支直接 `return 0` ——
所以日志里"`sched_setattr ret=0` 但啥也没发生"是**必然**的，不是 `pi_blocked_on` 为空。
修法：交替两个 nice（19 / 0），或交替 policy。

### 10.4 关键否定结论：sendmsg 载体在真机上**碰不到** waiter

为了判断"画的 0x50 字节到底有没有落在 `pi_blocked_on` 上"，用了"整窗填充"实验：

- `rt_mutex_adjust_pi()` 第一步只读 `waiter->prio`，与 `task->prio` 相等就 return（不碰 lock、不写内存）；
- 于是把 sendmsg 可写的**整个窗口**（`name` 128 B + `iovstack` 128 B，连续 T-0x1e8…T-0xe9）
  全部填成 `139`（nice=19 时的 `task->prio`），然后只打**一次** `sched_setattr(nice=19)`：
  - 若 waiter 的 `prio` 槽在这个窗口内 ⇒ 必然 early-return ⇒ **SURVIVED**；
  - 若不在窗口内 ⇒ 读到别的值 ⇒ 走链 ⇒ panic。

实测：**panic**。另外按 `waiter = T-0x190`、`T-0x198` 两种精确布局各跑一次，也都 panic。

⇒ **真机的 `rt_mutex_waiter` 不在 `[T-0x1e8, T-0xe9]` 这个窗口里**：

1. `README`/`target.h` 里的 `waiter = T-0x190` 是在 **808SH 的 `kernel.elf`** 上反汇编得到的，
   SH-04L 的构建（编译器/内联不同）显然不是这个值；
2. 项目自己在 `sendmsg_carrier.c` 注释里写的 `waiter = T-0x2d0`（"按实测偏移"）反而更接近真相；
3. 若真是 `0x2d0`，那 **sendmsg 载体（最深只到 T-0x1e8）永远够不到 waiter** ——
   这就是"载体链路看着全通、却永远写不出东西"的根因，也是为什么改 `namelen`/`prio`/页/`fake_task`
   都没有任何可观测变化。

### 10.5 下一步（按性价比）

1. **先拿到 SH-04L 自己的内核镜像**（OTA `boot.img` / 从设备 dump `kernel` 分区），
   在 VM 上用 `aarch64-linux-gnu-objdump` 反汇编 `do_futex`：
   - 找 `bl rt_mutex_wait_proxy_lock`，看第三个参数 `x2 = x29 - K` 的 `K`；
   - `waiter = do_futex_sp + (0x1f0 - K)`；再叠加 `SyS_futex` 帧 0x70 ⇒ `waiter = T - (0x260 - (0x1f0-K))`。
   - 顺手把 `___sys_sendmsg`/`core_sys_select` 的栈缓冲偏移一起重测。
   **在拿到这个数之前，任何栈载体实验都是盲打。**
2. 若确认 `waiter ≈ T-0x2d0`：换更深的载体（`setsockopt(IP_OPTIONS)` / `recvmsg` /
   `keyctl` 等，判据：缓冲起点 ≤ T-0x2d0 且内容为任意 qword），或直接改走
   **堆上 fake waiter + 地址泄漏**（`msg_msg` + KernelSnitch/mm 泄漏）——后者不再依赖栈偏移。
3. 修 harness：交替 nice；trigger 后先让 waiter 返回再打链；断言 `CMP_REQUEUE_PI == EDEADLK`。

### 10.6 复现命令

```bash
# VM 编译
CC=/home/ricewine/android-ndk/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang
$CC -O2 -static -o ghost_chain_probe2 ghost_chain_probe2.c -pthread

# 真机
adb push ghost_chain_probe2 /data/local/tmp/ && adb shell chmod 755 /data/local/tmp/ghost_chain_probe2
adb shell 'cd /data/local/tmp && ./ghost_chain_probe2'                    # 触发 + 伪 waiter + 交替 nice -> panic
adb shell 'cd /data/local/tmp && NO_CARRIER=1 NO_TRIGGER=1 ./ghost_chain_probe2'  # 对照 A：SURVIVED
adb shell 'cd /data/local/tmp && NO_CARRIER=1 ./ghost_chain_probe2'       # 对照 B：panic（UAF 存在）
adb shell 'cd /data/local/tmp && FILL13B=1 SAFE_PRIO=1 ./ghost_chain_probe2'      # 整窗填充：panic（窗口不含 waiter）
```

> 每次 panic 后设备约 30 s 自动重启；KASLR slide 会变，用 `kgslD` 重取（本次两次实测：`slide=0x826600000`（leaked `0xffffff882fda9a98`）、`slide=0x1660c00000`（leaked `0xffffff966a3a9a98`），均 2 MiB 对齐）。

### 10.7 追加：sendmmsg 更深窗口也不命中 ⇒ 真机 waiter 比 0x308 还深（或不在可画区）

`__sys_sendmmsg` 帧 0x160（`SyS_sendmmsg` 再 +0x10）⇒ `___sys_sendmsg` 的 `address` 落在 **T-0x248**，
`iovstack` 落在 **T-0x2c8**（808SH 反汇编实测：`ffffff8008f774c8: sub sp,sp,#0x160`、
`+0x98: bl ___sys_sendmsg`）。两段连续 ⇒ 可控窗口 `[T-0x2c8, T-0x1c9]`，
对应可命中 `X ∈ [0x209, 0x308]`。

把整窗填 139 + `sched_setattr(nice=19)`（只打一次）：

```
[probe] paint: ... prio=139
[probe] sendmsg ret=-1 errno=106
[probe] -> sched_setattr(tid=3659 nice=19) #0
（设备 panic，30 s 后重启）
```

结论：
- sendmsg 窗口覆盖 `X ∈ [0x129, 0x228]`，sendmmsg 覆盖 `X ∈ [0x209, 0x308]`，两次**都 panic**；
- ⇒ 真机的 `rt_mutex_waiter` 不在 `T-0x129 … T-0x308` 内，最可能是
  `futex_wait_requeue_pi` **没有被内联**进 `do_futex`，waiter 落在 `T-0x310 … T-0x380`
  （`do_futex` 0x1f0 + `sys_futex` 0x70 = 0x260，再叠一个 0x70~0x120 的独立帧）；
- 808SH 的 `waiter = T-0x190` 是"内联版"的几何，**在 SH-04L 上不成立**。

⇒ 在没有 SH-04L 镜像的前提下，继续用"改 payload 偏移"去试是徒劳的：
sendmsg/sendmmsg 的可写窗口最深只到 `T-0x2c8`，够不到 0x310 以下。
要么找到更深、能放任意 qword 的载体，要么彻底放弃栈载体改走**堆上 fake waiter**（`msg_msg` + KernelSnitch/slab 泄漏）。

---

## 11. GitHub 上每一条数据的判决表（不是"全错"）

判据：`✅` 真机或本机 `kernel.elf`/源码可复核；`⚠️` 只在 808SH 上成立或未验证；`❌` 已证伪。

### 11.1 ✅ 站得住（可以直接留在 README）

| 数据 | 复核方式 | 结果 |
|---|---|---|
| CVE-2022-25664 kgsl fence 泄漏可得 KASLR | 真机两次：`kgsl_syncsource_fence_ops` 泄漏 | slide `0x826600000` / `0x1660c00000`，均 2 MiB 对齐 |
| `slide = leaked-(base+0x172a298)+0x800` | 同上，6 次机内数据 + 2 次现场 | 自洽 |
| 符号恢复 125,751 条 @ `_text=0xffffff8008080000` | 本机 `nm kernel.elf` | 一致 |
| `init_task 0x259cb80` / `init_cred 0x25ade40` / `selinux_state 0x2822308` | `nm` | 完全一致 |
| `task_struct.pi_blocked_on = 0x8e8`、`prio = 0xa8` | 反汇编 `rt_mutex_adjust_pi`：`ldr x8,[x19,#2280]`、`ldr w9,[x19,#168]` | 一致 |
| `rt_mutex_waiter` 布局 `tree 0x00 / pi_tree 0x18 / task 0x30 / lock 0x38 / prio 0x40 / deadline 0x48`，size `0x50` | `rtmutex_common.h` + 反汇编 `[waiter+0x38]/[waiter+0x40]` | 一致 |
| 漏洞本体：`remove_waiter()` 清的是 `current->pi_blocked_on` | 本机二进制 `str xzr,[x20,#2280]`（x20=current）+ 源码 | 漏洞在 SH-04L 构建里存在 |
| 影响面：`2.6.39-rc1 … 7.1-rc1`，4.14.190 命中 | 上游公告 + 设备 `CONFIG_FUTEX_PI=y` | 成立 |
| 三 futex 拓扑 → `CMP_REQUEUE_PI` 返回 EDEADLK | 真机 3 次 | `-1/errno 35`，waiter 走 `out_put_keys` 不清指针 |
| **悬空 `pi_blocked_on` 真实存在** | 对照实验：不画栈、只交替 nice 打 `sched_setattr` | 内核 panic（设备 30 s 自动重启） |
| `namelen=32`（96 会打坏 `msg_sys`） | 源码 `copy_msghdr_from_user` + 项目实测 | 成立 |
| `CONFIG_CHECKPOINT_RESTORE` 未开 ⇒ 上游 `PR_SET_MM_MAP` 路子不可用 | 设备 `.config` | 成立（这条是项目自己做对的地方） |

### 11.2 ⚠️ 只在 808SH 上成立 / 未验证（必须在文档里标注来源）

| 数据 | 问题 |
|---|---|
| `waiter = T-0x190`、`address = T-0x168`、`iovstack = T-0x1e8` | 全部来自 **808SH 的 `kernel.elf`**（`futex_wait_requeue_pi` 被内联的版本）。真机实测：`T-0x129…T-0x308` 全都不命中 ⇒ **不能标为 SH-04L 数据** |
| `IMAGE_DELTA = -0x800` | 只在 kgsl `.rodata` 锚点上测过；跨段是否恒定未验证（直接影响 `init_task/init_cred/selinux_state` 写入地址） |
| `sizeof(mm_struct) = 0x370` vs `0x380` | 仓库三处自相矛盾，未定论 |
| KernelSnitch `stride 0x380 / order 3 / hash 2048` | **已复现**：仓库 HEAD 源码重建后真机 `--leak-only` 0.61 s 命中，`mm=0xffffffd38ed93b80`、`slab_base=0xffffffd38ed90000`，`0x3b80 = 17 × 0x380` 自洽，`attempt=2` |
| `T = stack_base + 0x4000 - 0x140` | 推导值；入口 sp 本身大概率对，但它不能补偿"waiter 偏移错" |

### 11.3 ❌ 已证伪（必须改）

| 断言 | 证伪方式 |
|---|---|
| `[550]`（`task_has_pi_waiters`/`task_top_pi_waiter`）是写不出来的第一堵墙 | 反汇编 `rt_mutex_adjust_prio_chain`：`cbz x27 → skip`（`orig_waiter=NULL` 时整段不执行）；`sched_setattr` 路径 `top_waiter` 恒空 |
| "owner 必须是完全可控的 `fake_task`（0x8e0）" | 同上；这条推出的"页/KernelSnitch 是必需品"整条链不需要 |
| "`p->pi_blocked_on == NULL`，`rt_mutex_adjust_pi` 第一行就 return" | 对照实验：不画栈也能 panic ⇒ 指针非空且被走进去 |
| "`sched_setattr` 路线走不通" | 走不通的真实原因是 ①固定 nice 在 `__sched_setscheduler` 里 `return 0`；②栈偏移错 |
| "waiter 在发起 requeue 的线程（`futex_requeue`）栈上" | 4.14 源码：`futex_requeue` 无 `rt_waiter` 局部变量，用 `this->rt_waiter`；waiter 线程自己的帧（`futex.c:3075/3110/2090`） |
| "栈载体 100% / sendmsg 栈写完成" | 真机整窗填充实验两次 panic ⇒ 载体够不到 waiter，"完成"只是"不崩" |
| `selinux_state.enforcing` 在 `+0` | 源码 `{bool disabled; #ifdef DEVELOP bool enforcing;}` + `DEVELOP=y` ⇒ **+1** |
| 进度表"写原语 0%，缺一个可控页" | 缺的不是页，是"能画到 waiter 的栈窗口/堆对象"；页对 `[7]` 通道完全无关 |

### 11.4 一句话

**不是"全错"**：泄漏/符号/偏移/漏洞机制/触发链/UAF 这些硬骨头全部是对的，而且是这个项目最有价值的部分；
**错的是"栈侧几何 + 由它推出的三堵墙与进度结论"**，而这一层恰好是 README 里写得最确定的部分——
文档把"808SH 上量的数"写成了"SH-04L 的实测结论"，这才是需要整体返工的地方。

### 10.8 仓库 HEAD 构建缺陷（两处，挡住"可编译"承诺）

1. `exploit/src/devices/offsets.h` 仍 `#include "ace6t/offsets.h"`、`op13/…` 等 9 个已被删除的目录 ⇒ 直接编译报 `fatal error`。
   修法：只保留 `#include "sh04l/offsets.h"`。
2. `exploit/README.md` 给的编译命令漏了 `src/core/ghostlock_uaf.c`（`ghostlock_requeue_min` / `ghostlock_uaf_probe` 的定义）⇒ 链接失败。

补齐这两处后编译成功，`--leak-only` 输出：

```
[*] KernelSnitch VALIDATED mm=ffffffd38ed93b80 order=3 stride=0x380 hash=2048 (0.61s)
[*] prepare_kernel_page ok attempt=2
[*] leak-only: mm=0xffffffd38ed93b80 slab_base=0xffffffd38ed90000 result=ok
```

### 10.9 KernelSnitch 的天花板 + 各载体深度实测（808SH ELF）

**KernelSnitch 只能泄 `current->mm`，结构上无法改成泄 kmalloc 页。**
证据在 `exploit/src/core/kernelsnitch/kernelsnitch.h::__mm_leak()`：

```c
for (mm_struct_candidate = slab_addr; ...; mm_struct_candidate += ks->mm_struct_sz) {
    for (i = 1; i < ks->collisions; ++i)
        found_hash = (futex_hash(ks->futex_addrs[0], mm_struct_candidate) ==
                      futex_hash(ks->futex_addrs[i], mm_struct_candidate));
```
`futex_hash(用户 futex 地址, mm)` —— 进入哈希的**唯一内核变量就是 `mm`**（私有 futex 的 key 里含 mm 指针）。
所以这个侧信道天生只能回答"当前进程的 `mm_struct` 在哪个地址"，无法指向 `msg_msg`/kmalloc-4k 页。
⇒ "用 KernelSnitch 定位可控堆对象"这条路**关门**。

各载体的用户可控栈缓冲实测（808SH ELF；相对深度＝离 `T` 多远）：

| 载体 | 调用链帧 | 用户缓冲位置 | 窗口 |
|---|---|---|---|
| `sendmsg` | `0x90 + 0x190` | `name @ T-0x168`、`iovstack @ T-0x1e8` | `T-0x1e8 … T-0xe9` |
| `sendmmsg` | `0x10 + 0x160 + 0x190` | `name @ T-0x248`、`iovstack @ T-0x2c8` | `T-0x2c8 … T-0x1c9` |
| `setsockopt(IP_*)` | `0x90+0x80+0x30+0x190` | `do_ip_setsockopt` 栈缓冲 `sp+0x10…0x30` ⇒ `T-0x2c0…T-0x2a0` | 12–40 B |
| `ioctl(/dev/kgsl-3d0)` | `0x70+0x30+0xd0+0x70` | `kgsl_ioctl_gpu_command` 参数 `sp+0x10` ⇒ `T-0x1d0` | ~0x30 B |

⇒ 标准路径最深只到 **`T-0x2c8`**；而整窗填充实验已经证明真机 waiter 不在 `T-0x129…T-0x308`。
**在没有 SH-04L 镜像的前提下，栈载体这条路已经走到头了。**

### 10.10 路线 B 第一轮：静态扫描器（未找到 ≥0x300 的栈载体）

工具：`_repo/audit/find_deep_carriers.py`（全符号 + 调用图 + 帧 + copy 目标）、`scan2.py`~`scan5.py`（nm 表 + BL 扫描 + 简单寄存器数据流）。

已知可用的静态事实（808SH ELF）：

| 入口 | 自身帧 | 链上累计 |
|---|---|---|
| `SyS_ioctl` → `do_vfs_ioctl` → `vfs_ioctl` → `f_op->unlocked_ioctl` | 0x40 / 0x90 / 0x20 | **0xF0**（handler 之前） |
| `setsockopt` → `sock_setsockopt` → `ip_setsockopt` → `do_ip_setsockopt` | 0x90/0x80/0x30/0x190 | **0x2d0** |
| `sendmmsg` → `__sys_sendmmsg` → `___sys_sendmsg` | 0x10/0x160/0x190 | **0x300**（已实测，窗口 `T-0x2c8…T-0x1c9`） |
| `kgsl_ioctl` → `kgsl_ioctl_helper` → `kgsl_ioctl_gpu_command` | 0x30/0xd0/0x70 | **0x1e0** |

结论：
- 全核里 **893 个函数**调用 `__arch_copy_from_user`，但把 `x0` 自动解析成"栈目标"这一步在多数函数里要穿过 `mov x0,x20/x19` 之类的中间寄存器，
  扫描器目前只做到"能列出调用点"，**还没有产出可信的 ≥0x300 候选**；
- 已手工核算的 4 条标准路径里，最深的 `sendmmsg` 也只到 `T-0x2c8`，而整窗实验已把 `T-0x129…T-0x308` 全部否定；
- 也就是说：**在"标准 syscall + 栈缓冲"这一类里，很可能不存在能覆盖真机 waiter 的载体**。
  继续 B 需要把扫描器做成真正的寄存器数据流（含 x19/x20 保存链 + 分支合并），并且把 ioctl handler 的间接调用深度接上；
  即便做完，也可能得到"候选为空"的结论。

---

## 12. 修正（2026-12-14 03:10）：`waiter = T-0x190` 是对的，§10.4/§10.9 的"偏移错"结论作废

### 12.1 用源码重建，实测帧偏移

- 源码：`/home/ricewine/File/SH-04L_030000.tar.gz` 解出的
  `SH-04L_030000/LINUX/android/kernel/msm-4.14`（与之前 `~/sh04l_work` 里的 `futex.c`/`rtmutex.c` md5 完全一致）
- 配置：`arch/arm64/configs/vendor/kars_defconfig`（设备配置）
- 工具链：AOSP prebuilt `clang-r365631c`（9.0.8）、`clang-r377782d`（10.0.6）；设备用的是 `clang 10.0.7`（`/proc/version`）
- 只编 `kernel/futex.o`（`CONFIG_LTO_NONE=y`，单文件产物 = 整核产物）

| 构建 | `sys_futex` 帧 | `do_futex` 帧 | waiter 参数 | **waiter 相对 T** |
|---|---|---|---|---|
| clang 9.0.8 + kars | 0x70 | 0x220 | `add x2, sp, #0x100` | **T-0x190** |
| clang 10.0.6 + kars | 0x70 | 0x200（x29=E-0x60） | `sub x2, x29, #0xc0` | **T-0x190** |
| 808SH `kernel.elf`（clang 10.0.7） | 0x70 | 0x1f0（x29=E+0x190） | `sub x2, x29, #0xc0` | **T-0x190** |

三种构建全部给出 `T-0x190`。⇒ **README 里的 `waiter = T-0x190` 是对的**，
§10.4/§10.9 基于"整窗填充"的否定结论**作废**。

### 12.2 之前的填充实验为什么无效

1. `FILL13B` 把字节填成 `0x8b`，于是 `waiter->prio`（32 位）读成 `0x8b8b8b8b`，
   和 `task->prio`(=139) 永不相等 ⇒ 必然走链 ⇒ 必然 panic。**测试本身有 bug。**
2. `SAFE_PRIO`（prio=139 + nice=19）与 `POLCNG`（prio=120 + policy=SCHED_BATCH/nice=0）
   仍然是"一打 `sched_setattr` 就 panic"，说明没有命中 `waiter->prio`，
   剩下的可能：`task->prio` 被 PI 提升过、或悬空指针不在这条线程的 `T-0x190`。
3. 新加的 `WIDE139`（把 qword 139 铺满 `name[128]`，覆盖 `X ∈ [0x129,0x1a8]`）
   **仍然 panic** ⇒ 优先级槽不在 `T-0x168…T-0xe9`，或 `task->prio ≠ 139`。

### 12.3 另一个已观测到的独立隐患

有几次 panic 发生在 waiter 从 `FUTEX_WAIT_REQUEUE_PI` **返回之前**（日志停在 TRIGGER-OK）。
说明 requeue 失败路径把 `pi_state` 的最后一个引用 `put` 掉后，
`futex_wait_requeue_pi` 的超时路径仍可能解引用它（`q.pi_state == NULL`）。
⇒ 正确做法是 **EDEADLK 之后立刻 `FUTEX_WAKE(f_wait)`**，让 waiter 走
`handle_early_requeue_pi_wakeup()` 的 `-EWOULDBLOCK` 分支（不碰 `pi_state`），
而不是等 400ms/2.5s 超时。这条已写进探针（需确认补丁真的编进去了）。

### 12.4 下一步（按顺序）

1. 修好探针：确认 `FUTEX_WAKE` 分支生效；日志里必须出现 `FUTEX_WAKE(f_wait)` 且 waiter 返回 `-EWOULDBLOCK`
   （不是 `ETIMEDOUT`）；然后再跑 `SAFE_PRIO`。
2. 若 `SAFE_PRIO` 仍然 panic：做一次**全核构建**（clang 10.0.6 + kars_defconfig），
   用产物里的 `kgsl_syncsource_fence_ops` 偏移与设备泄漏对比：
   - 若等于 `0x172a298`（808SH 值）⇒ 我们的构建与 808SH 同源，设备差 `-0x800` 只能来自配置/补丁；
   - 若等于 `0x172a298 - 0x800` ⇒ 我们的构建与设备一致 ⇒ 直接信 `T-0x190`，
     问题就出在 `task->prio`/触发路径，而不是偏移。
3. 把 `task->prio` 变成可观测量：临时给 waiter 线程设 `SCHED_BATCH` 后读
   `/proc/<tid>/stat` 的 `prio` 字段（第 18 列），确认它到底是 120 还是被 PI 提升成别的值。

---

## 13. 挂起判定实验 + 终点分析（2026-12-14 03:20）

### 13.1 挂起 oracle 仍未区分开

用一个"已知映射、值为非零"的假锁把 `[5] raw_spin_trylock` 卡成死循环（预期挂住而不是 panic）：

```
paint: task=0xffffff8008080000 lock=0xffffff91d381c480 prio=0   # init_task+0x100，slide 现取
-> sched_setattr(...) #0
（设备 panic）
```

**但这个 oracle 也不干净**：`init_task+0x100` 那个 32 位字如果恰好是 0，
`trylock` 会成功 → 链继续走到 `[7]` → 一样会崩。要把它变成二分信号，
必须先能*读*到一个确定的非零字，而芯片上没有读原语。⇒ 放弃"盲 oracle"，改走 §13.3。

同时确认了一条限制：`futex_requeue()` 的错误路径是 `break`（不 wake 那个失败的 waiter），
所以 waiter 只能靠**超时**退出；`FUTEX_WAKE` 对带 `rt_waiter` 的 q 直接 `-EINVAL`。
⇒ 触发流程必须按"超时返回后再画栈、再打链"来设计，且要容忍超时路径偶发的 `pi_state` 崩溃。

### 13.2 这个漏洞能不能到 root（终点判断）

能，但**单靠这一条写原语不够**，还差一块拼图，而且这块拼图在本机上是可替代的：

| 环节 | Nebula（x86 + CEA） | 本机（arm64, 无 CEA） |
|---|---|---|
| 写什么值 | CEA 地址（已知+可控） | **自己线程的内核栈地址**（写原语天然吐出来的 `&waiter->tree_entry`），内容是我们在 sendmsg 帧里写的 |
| 写到哪 | `inet6_protos[IPPROTO_UDP]` | 同类指针表（需满足 `t-8`=0、`t+8`=0、`t+0x10`=0） |
| 触发解引用 | 回环 IPv6 UDP 包 | 同 |
| 控制流 | CEA 上的伪 `inet6_protocol` + ROP | **栈上的伪 `inet6_protocol`**（sendmsg 阻塞期间保持存活）+ 内核 text gadget |
| 提权收尾 | DirtyMode 改 `core_pattern` 模式位 | 同，或直接改 `selinux_state`/`cred`（需要第二次写） |

关键点：
- `CONFIG_LTO_NONE=y`、配置里**没有 CFI**（无 `CONFIG_CFI_CLANG`）⇒ 函数指针劫持不受 CFI 限制；
- 写原语吐出的值指向**我们自己的内核栈**，而那 0x50 字节是我们写的 ⇒ 它就是本机的"CEA 替身"；
- 只要能把 `&stack` 写进一个"后续会被当函数表解引用"的指针槽，就能拿 PC。
  `inet6_protos[17]` 在 4.14 的邻居（16/18/19）大概率仍为 NULL（数组在 .bss，只有少数协议注册），
  但**必须在真机上确认**（用 kgsl 泄漏读不了，只能在拿到写原语后自证）。

⇒ 结论：**方向是对的，终点可达**；当前缺的不是终点设计，而是"写原语到底有没有落地"的可观测判定。

### 13.3 下一步（唯一能自洽的验证顺序）

1. **全核构建做指纹比对**（clang 10.0.6 + kars_defconfig，`make -j8 Image.gz`）：
   读产物里 `kgsl_syncsource_fence_ops` 的偏移，与设备泄漏（`0x172a298 - 0x800`）对齐。
   - 一致 ⇒ 我们的构建 = 设备构建 ⇒ `T-0x190` 无可争议，问题只在 payload/触发；
   - 不一致 ⇒ 说明 config/补丁还有差异，先修构建再谈 payload。
2. 用**可控目标**验证写：把 `target` 选在 `selinux_state` 里满足约束的 8 字节槽，
   写完后 `getenforce` 从 Enforcing 变 Permissive 即为"写已落地"的**正面证据**（不再是 panic 反证）。
3. 写落地后，按 §13.2 走 `inet6_protos[17]` + 栈上伪 `inet6_protocol` 的 CFH 路线。

---

## 14. 状态检查（2026-12-14 03:25）：SH-04L 源码不完整，全核指纹路线被堵

### 14.1 全核构建失败原因（不是工具链问题）

```
sound/core/control.c:35:10: fatal error: 'sharp/shaudio_sdm845.h' file not found
make[1]: *** [sound] Error 2
```

- `sharp/shaudio_sdm845.h` **不在** `SH-04L_030000.tar.gz` 里（`tar tzf | grep shaudio` = 0）；
- `~/sh04l_work` 那棵树里也没有；
- ⇒ **Sharp 放出来的内核源码是裁剪过的**，缺 vendor 私有文件，原样无法全核编译。

（顺带说明：项目进度表里"内核源码树 100%、编译出 Image.gz"这一条，
要么是在别的树/带 stub 的情况下完成的，要么那次构建也没有真正过 `sound/`。
用这棵树 + `kars_defconfig` 直接 `make vmlinux`，在 `sound/core` 就断。）

### 14.2 因此"全核指纹比对"不可行

指纹比对要求"整核链接后的符号布局"。缺文件就无法生成与设备一致的 `vmlinux`，
强行 stub 会改变代码体积 → 布局失真，比出来的偏移没有意义。

### 14.3 但偏移这件事其实已经收敛了

`kernel/futex.o` 单文件分析（不需要全核、不受缺文件影响）：

| 构建 | `sys_futex` 帧 | `do_futex` 帧 | waiter | 相对 T |
|---|---|---|---|---|
| clang 9.0.8 + kars | 0x70 | 0x220 | `sp+0x100` | **T-0x190** |
| clang 10.0.6 + kars | 0x70 | 0x200 | `x29-0xc0` | **T-0x190** |
| 808SH ELF（10.0.7） | 0x70 | 0x1f0 | `x29-0xc0` | **T-0x190** |

三个不同编译器的结果完全一致 ⇒ `T-0x190` 基本可以定案，不是当前瓶颈。

### 14.4 当前真正没解决的两件事

1. **prio 相等 oracle 不成立**：真机 `/proc/<tid>/stat` 显示 `priority=20 / nice=19`
   （按语义应为 39），说明 `p->prio` 不是"nice 值 + 120"这么简单（PI 提升/RT 语义介入）。
   所以"把 `waiter->prio` 画成 139 让链早退"这个判定方法本身是坏的。
2. **没有一个"写已落地"的正面证据**：所有失败都表现为 panic，而 panic 也可能来自
   `[5]` 之后（锁值恰好为 0 → trylock 成功 → 继续走）。没有读原语，无法二分。

### 14.5 下一步建议（不再依赖全核构建）

1. 用 **kgsl 泄漏 + `selinux_state` 的 8 字节槽**做正面验证：先确认该槽的
   `t-8`/`t+0x10` 是否真的为 0（`selinux_state+0x10` 是 `avc` 指针，多半非 0 ⇒ 不行），
   若不行就换 `.bss` 里的大片零区 + 一个可观测副作用（如 `sysctl` 数据指针）。
2. 或者**放弃"先证明再打"**，直接把 Nebula 链在栈上拼出来：
   `target = inet6_protos[IPPROTO_UDP]`（`t-8`/`t+8`/`t+0x10` 需真机确认），
   写进去的值就是 `&waiter`，然后把伪 `inet6_protocol` 放在 sendmsg 帧里、发包触发 CFH。
   成功是"拿到 PC"，失败是 panic —— 对这条链来说两者都只差一次实验。

---

## 15. 全核构建尝试记录（2026-12-14 03:30，为"指纹比对"服务）

目标：用 SH-04L 源码 + `kars_defconfig` + clang 10 重建 `vmlinux`，
对比产物里 `kgsl_syncsource_fence_ops` 偏移与真机泄漏（`0x172a298 - 0x800`）。

| 步骤 | 结果 |
|---|---|
| `kars_defconfig` + clang 9.0.8 | `sound/core/control.c: 'sharp/shaudio_sdm845.h' file not found` |
| 关掉 `CONFIG_SH_AUDIO_DRIVER` + clang 10.0.6 | 编到 3800+ 个 `.o`，最终链接失败：`gsi.o: dangerous relocation: unsupported relocation`（GNU ld 2.38 太新，OEM 用 binutils 2.27） |
| 改 `LD=ld.lld` | 链接失败：`___kcrctab+gsi_write_channel_scratch` undefined（`CONFIG_MODVERSIONS=y` 在 clang 构建下缺 CRC） |
| 关 `MODVERSIONS` + lld | 未跑完（会话结束） |

结论与限制：
- **SH-04L 源码发布不全**：`include/sharp/` 只有 `shaudio_wcd934x_notifier.h`，
  `shaudio_sdm845.h` 在整机上都不存在（`find / -name` 无结果，tarball 里也没有）；
  `~/sh04l_work/*.log` 里那几次构建**同样都是失败日志**（asm-offsets / vdso 报错）。
- 因此"整核指纹"路线需要先补 3 个东西：缺的 vendor 头、binutils 2.27（AOSP prebuilt）、
  以及 `MODVERSIONS` 的处理；补齐后布局才可能与设备一致。
- **偏移问题不依赖这条路线**：`kernel/futex.o` 单文件分析（不受缺文件影响）已经三份构建一致给出 `T-0x190`。
