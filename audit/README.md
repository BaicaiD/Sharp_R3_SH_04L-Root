# audit —— SH-04L GhostLock 复核与探针（2026-12-14）

> **只想要“现在确定的数据” → 看 [`CONFIRMED-DATA.md`](CONFIRMED-DATA.md)**（已验证 / 未验证 / 已证伪三张表，换 CVE 时直接参考）

本目录是「复核 + 真机验证 + 静态分析」的产物，**不是 exploit**。
所有结论都标注了证据来源：真机运行、`kernel.elf` 反汇编、或 SH-04L 源码重建。

## 一、已验证（真机，AQUOS R3 SH-04L / 4.14.190-perf / uid 2000 / Enforcing）

| 项 | 证据 |
|---|---|
| `CVE-2022-25664` 泄漏可用，`slide` 2 MiB 对齐 | 多次现取：`0x826600000`、`0x1660c00000`、`0x160e200000` … |
| 三 futex 拓扑 → `FUTEX_CMP_REQUEUE_PI` 返回 `-1/EDEADLK` | 稳定复现（`ghost_req_probe`） |
| waiter 从 `FUTEX_WAIT_REQUEUE_PI` 返回 `ETIMEDOUT` 且**不做 cleanup** | `handle_early_requeue_pi_wakeup()` 走 `out_put_keys` |
| **悬空 `pi_blocked_on` 真实存在且会被 `sched_setattr` 走到** | 对照实验：不画栈、只交替 nice 打 `sched_setattr` ⇒ 内核 panic |
| `KernelSnitch` 可用 | 仓库 HEAD 源码重建后 `--leak-only` 0.61 s 命中 `mm` + `slab_base` |

## 二、已修正的关键结论

1. **`waiter = T-0x190` 是对的**（三份构建一致）：

   | 构建 | `sys_futex` | `do_futex` | waiter |
   |---|---|---|---|
   | clang 9.0.8 + kars_defconfig | 0x70 | 0x220 | `sp+0x100` ⇒ T-0x190 |
   | clang 10.0.6 + kars_defconfig | 0x70 | 0x200 | `x29-0xc0` ⇒ T-0x190 |
   | 808SH `kernel.elf`（clang 10.0.7） | 0x70 | 0x1f0 | `x29-0xc0` ⇒ T-0x190 |

2. **`[550]` 在 `sched_setattr` 路径上不执行**：`orig_waiter=NULL` ⇒ `top_waiter=NULL` ⇒
   `rt_mutex_adjust_prio_chain` 里 `cbz x27 → skip`，`task_has_pi_waiters` / `task_top_pi_waiter` 一次都不跑。
   ⇒ “owner 必须是可控 `fake_task`” 这个前提不成立。

3. **固定 nice 的 `sched_setattr` 是空转**：`__sched_setscheduler()` 在 `policy` 和 `nice` 都没变时
   直接 `return 0`，到不了 `if (pi) rt_mutex_adjust_pi(p)`。必须交替 nice 或改 policy。

4. **`KernelSnitch` 只能泄 `current->mm`**：`futex_hash(用户地址, mm)` 里唯一的内核变量是 `mm`，
   结构上无法指向 `msg_msg`/kmalloc 页。

5. **唤醒路径受限**：`futex_requeue()` 错误路径只 `break`（不唤醒失败者）；
   `futex_wake()` 见到 `rt_waiter` 直接 `-EINVAL`。⇒ waiter 只能靠超时退出。

6. **`enforcing` 在 `selinux_state + 1`**（不是 +0）。

## 三、未解决 / 下一步

- 还没拿到“写原语已落地”的**正面证据**（所有失败都表现为 panic，且 `[5]` 之后也可能 panic）。
- `p->prio` 不是 `nice+120`（真机 `/proc/<tid>/stat` 显示 `priority=20 / nice=19`），
  所以“画 `prio=139` 让链早退”的判定 oracle 不成立。
- SH-04L 源码**缺 vendor 文件**（`sharp/shaudio_sdm845.h`），原样无法全核编译；
  关掉 `CONFIG_SH_AUDIO_DRIVER` 后可以编到链接阶段，再被 `gsi.o` 的
  `dangerous relocation` / `MODVERSIONS` 卡住（详见 `AUDIT-GhostLock-SH04L.md` §12~§14）。

## 四、文件

```
audit/
├── AUDIT-GhostLock-SH04L.md     复核报告（§10 起为真机实测与修正）
├── ionstack2.txt                NebuSec 原文（对照用）
├── probe/
│   ├── ghost_req_probe.c        只验触发（EDEADLK/ETIMEDOUT），安全可反复跑
│   ├── ghost_chain_probe.c      链入口探针（第一版）
│   ├── ghost_chain_probe2.c     主探针：NO_CARRIER / NO_TRIGGER / SAFE_PRIO / POLCNG / FILL13B / WIDE139 / SHIFT / LEAK_OBJ
│   └── waketest.c               FUTEX_WAKE 行为验证（EINVAL 来源）
└── tools/
    ├── find_deep_carriers.py    全符号 + 调用图 + copy_from_user 栈目标扫描
    ├── scan2.py                 快速版（nm 文本表 + BL 扫描）
    └── dump_syms.py             复用仓库 tools/find_kallsyms.py 一次性导出全部符号
```

## 五、复现（真机）

```bash
# 1) 编译探针（VM，NDK clang）
CC=$HOME/android-ndk/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang
$CC -O2 -static -o ghost_req_probe probe/ghost_req_probe.c -pthread

# 2) 只看触发（安全）
adb push ghost_req_probe /data/local/tmp/ && adb shell chmod 755 /data/local/tmp/ghost_req_probe
adb shell 'cd /data/local/tmp && ./ghost_req_probe'
#   期望：CMP_REQUEUE_PI ret=-1 errno=35 (EDEADLK) ；waiter ret=-1 errno=110 (ETIMEDOUT)

# 3) 链入口探针（会 panic；每次约 30 s 自动重启）
adb shell 'cd /data/local/tmp && NO_CARRIER=1 NO_TRIGGER=1 ./ghost_chain_probe2'  # 对照 A：SURVIVED
adb shell 'cd /data/local/tmp && NO_CARRIER=1 ./ghost_chain_probe2'               # 对照 B：panic（UAF 存在）
```

## 六、CVE-2026-64560 已结案（2026-12-14，证伪）

`posix-cpu-timers` non-leader-exec 那条线**在这台机器上不成立**：
`release_task(leader)` → `__exit_signal()` → `posix_cpu_timers_exit_group()` →
`cleanup_timers(sig->cpu_timers)` 已经用 `list_del_init()` 把节点摘干净，
`posix_cpu_timer_del()` 跳过 `list_del` 之后没有任何悬空引用。

- 源码证据 + 真机证据（4800 次 kmalloc-256 分配 / 600 次链表遍历零事件）：
  [`docs/07-cve-2026-64560-assessment.md`](../docs/07-cve-2026-64560-assessment.md) **§14**
- 探针：[`probe/cve_2026_64560_reclaim.c`](probe/cve_2026_64560_reclaim.c)
  （一线程一 socket、SOCK_STREAM 填队、绑核、持续 churn、用 `arm_timer()` 做同步遍历触发器）
- 表：[`CONFIRMED-DATA.md`](CONFIRMED-DATA.md) §8 新增三行
