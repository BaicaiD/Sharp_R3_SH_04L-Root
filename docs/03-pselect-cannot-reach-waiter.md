# 为什么 `pselect` 载体够不到 `rt_mutex_waiter`

> 结论：**结构性够不到，差 8 字节，零重叠。** 与 `PSELECT_SHIFT` 取什么值无关。
> 修订日期：2026-12-14（真机 + `kernel/futex.c` / `fs/select.c` 源码复核）

---

## 1. 两个地址先定死

### 1.1 waiter 在哪

```
sys_futex    sub sp,#0x70    → sp  = T-0x70
do_futex     sub sp,#0x1f0   → sp2 = T-0x260        ← 帧底（不是 waiter！）
             waiter = x29-0xc0 ; x29 = sp2+0x190
                    = T-0x260 + 0x190 - 0xc0
                    = T-0x190
```
`waiter` 覆盖 `T-0x190 … T-0x140`（`sizeof(struct rt_mutex_waiter) = 0x50`）：

| 字段 | 偏移 | 绝对地址 |
|---|---|---|
| `tree_entry` | 0x00 | `T-0x190` |
| `pi_tree_entry` | 0x18 | `T-0x178` |
| `task` | 0x30 | `T-0x160` |
| `lock` | 0x38 | `T-0x158` |
| `prio` | 0x40 | `T-0x150` |
| `deadline` | 0x48 | `T-0x148` |

三份构建一致（clang 9.0.8 / clang 10.0.6 + `kars_defconfig`；808SH `kernel.elf` 的 clang 10.0.7）。

### 1.2 pselect 的缓冲在哪

`fs/select.c::core_sys_select()`：

```c
long stack_fds[SELECT_STACK_ALLOC / sizeof(long)];   /* 256 B */
size = FDS_BYTES(n);
if (size > sizeof(stack_fds) / 6) {                  /* 6 份平分 256 B */
        bits = kmalloc(...);                          /* ← 走堆，栈上就没有了 */
} else {
        bits = stack_fds;                             /* ← 栈路径 */
}
fds.in  = bits;            fds.out = bits + size;    fds.ex  = bits + 2*size;
fds.res_in = bits + 3*size; … res_ex = bits + 5*size;
```

- 栈路径条件：`size ≤ 42` ⇒ `FDS_BYTES(n) ≤ 40` ⇒ **`n ≤ 320`**（本仓库 `PSELECT_ROUTE_NFDS = 320`）；
- `core_sys_select` 的帧：`sub sp,#0x1c0`、`x29 = sp+0x160`、`stack_fds = sp+0x50`；
- `SyS_pselect6` 帧 0xa0 ⇒ `stack_fds = T-0x210`。

用户可控的只有 `in / out / ex` 三段，共 `3 × 40 = 120 B`（`0x78`）：

```
[T-0x210]  in  (40 B)
[T-0x1e8]  out (40 B)
[T-0x1c0]  ex  (40 B)
[T-0x198]  res_in 开始（内核清零，不可控）
```

## 2. 两个区间不重叠

```
pselect 可控 : [T-0x210, T-0x198)
waiter       : [T-0x190, T-0x140)
                     ↑ 相差 8 字节
```

`T-0x198` 与 `T-0x190` 之间差 **0x8=8 字节**，即 pselect 的可控区**结束在 waiter 开始之前**。
所以：

- `PSELECT_SHIFT = -6 / 0 / +14` 都只是在 15 个 word（`0x78` B）内部挪，
  整段仍在 `[T-0x210, T-0x198)`；
- `nfds > 320` 会被 `core_sys_select()` 切到 `kmalloc`，栈上直接没有缓冲，
  也补不上这 8 字节；
- 结论：**`pselect` 载体的上限是 `T-0x198`，物理上碰不到 `T-0x190`。**

## 3. 对照：真正够得到的是 `sendmsg`

```
sys_sendmsg      sub sp,#0x90    → sp  = T-0x90
___sys_sendmsg   sub sp,#0x190   → sp2 = T-0x220 ; x29 = sp2+0x140 = T-0xe0
                 address = x29-0x88 = T-0x168      （128 B）
                 iovstack = sp2+0x38 = T-0x1e8     （8 × 16 = 128 B）
```
两段连续 ⇒ 可控窗口 `[T-0x1e8, T-0xe9]`（256 B），完整覆盖
`waiter [T-0x190, T-0x140)`：

| waiter 字段 | 落点 | 在 sendmsg 载体里的位置 |
|---|---|---|
| `tree_entry` 三件套 | `T-0x190 … T-0x179` | `iov[5].len` / `iov[6].base` / `iov[6].len` |
| `pi_tree_entry` | `T-0x178 … T-0x161` | `iov[7].base` / `iov[7].len` / `name[0]` |
| `task` | `T-0x160` | `name[0x08]` ✅ 任意 |
| `lock` | `T-0x158` | `name[0x10]` ✅ 任意 |
| `prio` | `T-0x150` | `name[0x18]` |
| `deadline` | `T-0x148` | `name[0x20]` |

这与 `devices/sh04l/target.h` 里的 `SMC_OFF_TASK=0x08 / SMC_OFF_LOCK=0x10 /
SMC_OFF_PRIO=0x18 / SMC_OFF_DEADLINE=0x20` 完全一致。

## 4. 那 `success=1 step=0 errno=0` 说明什么

只说明：

1. `pselect` 系统调用返回 0（fd_set 里有就绪 fd，或超时返回）；
2. `get_fd_set()` 把 15 个 word 完整拷进了内核栈，没有 EFAULT；
3. `pselect_put_global_word()` 的落点检查全部通过。

**不说明**它碰到了 `rt_waiter`。要验证"命中"，必须看 waiter 的字段是否被改写，
而这一步需要读原语或可供观测的副作用——本机都没有。

## 5. 附录：若仍想保留 pselect 路线

唯一可行的改法是**把 waiter 搬到 pselect 能覆盖的地方**，而这不可能：
`waiter` 的地址由 `futex_wait_requeue_pi()` 的栈帧决定，用户态无法移动它。
因此 pselect 只能用于其它目的（例如 `select` 的 `stack_fds` 在别的偏移上做别的事），
**不能作为 GhostLock 的 waiter 载体**。
