# 续接说明（CVE-2026-64560 分支）

> 分支：`cve-2026-64560`　基线提交：`915ba40`（main 上的最后状态）
> 目的：换机器/隔几天回来时，照这份文件 10 分钟内恢复现场。

---

## 1. 现在做到哪一步

| 阶段 | 状态 | 证据位置 |
|---|---|---|
| 源码判据：4.14 是**确定性 UAF** | ✅ 已确认 | `docs/07-cve-2026-64560-assessment.md` §10 |
| 触发最小集 | ✅ 明确：≥2 线程 + 已 arm 的 `CLOCK_PROCESS_CPUTIME_ID` + 非 leader 线程 `execve` | 同上 |
| 纯触发探针 | ✅ `audit/probe/cve_2026_64560_race.c`，能稳定走完不崩（静默 UAF） | §11 |
| 回收尺寸 | ✅ `sizeof(struct k_itimer)=240` ⇒ kmalloc-256 | §12 |
| 回收探针 v1 | ✅ 已写 `audit/probe/cve_2026_64560_spray.c`；**但本机 `msgget` 返回 ENOSYS** | §13 |
| 下一步 | ⬜ 换 `add_key`（或 AF_UNIX `sendmsg`）喷 kmalloc-256，再触发 `list_del` | §13.2 |

## 2. 环境（我这边实测过的）

### 2.1 Linux 构建机 `ricewine@192.168.159.128`

| 路径 | 内容 |
|---|---|
| `~/File/SH-04L_030000.tar.gz` | Sharp 放出的 SH-04L 源码（**裁剪版**，缺 `include/sharp/shaudio_sdm845.h`） |
| `~/sh04l_src/SH-04L_030000/LINUX/android/kernel/msm-4.14` | 已解出的内核树（本分支所有反汇编都基于它） |
| `~/clang10/` | AOSP prebuilt `clang-r365631c`（9.0.8） |
| `~/clang10d/` | AOSP prebuilt `clang-r377782d`（10.0.6，**设备是 10.0.7**，用这个最接近） |
| `~/kb10/` | 上述树 + `kars_defconfig` 的 out 目录（只编过 `kernel/futex.o`、`net/socket.o`、`kernel/time/posix-timers.o`） |
| `~/sym/kernel.elf` | 808SH 的 `kernel.elf`（125,751 符号，反汇编参考） |

编译单个内核对象（不编整核，`CONFIG_LTO_NONE=y` 所以单文件产物即可信）：

```bash
S=~/sh04l_src/SH-04L_030000/LINUX/android/kernel/msm-4.14; O=~/kb10; CL=~/clang10d/bin
make -C $S O=$O ARCH=arm64 CC=$CL/clang CLANG_TRIPLE=aarch64-linux-gnu- \
     CROSS_COMPILE=aarch64-linux-gnu- LD=aarch64-linux-gnu-ld.bfd \
     kernel/time/posix-timers.o net/socket.o kernel/futex.o
```

### 2.2 设备 `/data/local/tmp`

| 文件 | 用途 |
|---|---|
| `kgslD` | CVE-2022-25664 泄漏（取 slide；失败就重跑，`MAX_TRIES=10` 一般 attempt 1~4 命中） |
| `gl04h` | 仓库 HEAD 重建的 `--leak-only`（KernelSnitch，取 `mm`/`slab_base`） |
| `ghost_req_probe` | 只验 GhostLock 触发（EDEADLK/ETIMEDOUT），安全可反复跑 |
| `cve_64560` | 2026-64560 纯触发探针（`--selftest` / `--helper` / `ARM_N` / `ARM_N2`） |
| `cve_64560_spray` | 2026-64560 回收版 v1（当前用 `msgsnd`，本机 ENOSYS） |

编译探针（任意一台有 NDK 的机器）：

```bash
CC=~/android-ndk/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang
$CC -O2 -w -static -pthread -o cve_64560_spray audit/probe/cve_2026_64560_spray.c
adb push cve_64560_spray /data/local/tmp/ && adb shell chmod 755 /data/local/tmp/cve_64560_spray
```

## 3. 下一步（按顺序，最多两次实验）

### 3.0 喷法实测结果（2026-12-14）

| 喷法 | 实测 | 结论 |
|---|---|---|
| `msgsnd`（msg_msg） | `msgget` → **errno 38 ENOSYS** | 不可用（无 SysV IPC） |
| `add_key("user", 240)` | `errno 13 EACCES` | 不可用（SELinux 拒） |
| AF_UNIX `sendmsg`（skb data） | 512/512 发送成功；`SPRAY_LEN` 扫 64/128/176/240 **全部存活** | 喷洒可用，但**没有可观测命中**（`/proc/slabinfo` 在本机不存在，无法确认落档） |
| `setxattr`（240B） | 未测 | 仅瞬时占位，只能做穿插 |

### 3.0.2 struct k_itimer 字段偏移（808SH kernel.elf 反汇编实测）

`posix_cpu_timer_del` 在 808SH 里是独立符号（`0xffffff800816fb70`），反汇编直接给偏移：

| 指令 | 结论 |
|---|---|
| `ldr x19, [x0, #152]` | `it.cpu.task` @ **0x98** |
| `add x21, x0, #0x78` | `&it.cpu.entry` @ **0x78** |
| `ldr w8, [x20, #160]` | `it.cpu.firing` @ **0xa0** |
| `ldp/stp x?, x?, [x20, #120]` | `entry.next` @0x78 / `entry.prev` @0x80 |
| 删除后回写 0xdead000000000100 | LIST_POISON1/2 |

伪造布局（对象 0xF0 = 240B）：`0x78 entry.next`、`0x80 entry.prev`、`0x98 task`、`0xa0 firing(0)`。

⚠️ 反汇编里有 `__list_del_entry_valid` 调用 ⇒ 本机 **CONFIG_DEBUG_LIST=y**：
`list_del` 会先校验 `prev->next == entry && next->prev == entry`，
所以 prev/next 不能乱填，必须指向“能读且自洽”的内存。

### 3.0.1 长度扫描结论（2026-12-14 晚）

`SPRAY_LEN ∈ {64,128,176,240}` × `MSG_N=512`：全部 `skb ok=512/512` 且**不崩**。
`/proc/slabinfo` 在本机不存在（`No such file`），无法用 slab 计数确认落档。

⇒ 结论：**换个长度再试这条路已经走到头**。下一次不要再扫长度，直接做下面两件事之一：
1. **伪造 + 强制 list_del**：把 skb 内容伪造成「`it.cpu.expires` 已到期、`it_interval=0`」，
   让 `run_posix_cpu_timers()` 主动对 freed 节点摘链 —— 这才是会产生写/崩的动作；
2. 换 `SOCK_STREAM` 或 `setxattr(240)` 做对照，确认到底是没回收，还是回收了但遍历不崩。

### 3.1 确认可用喷法

写 `keytest.c`（10 行）：`add_key("user", "k", buf, 240, KEY_SPEC_PROCESS_KEYRING)`
→ 打印返回值/errno。

- 成功 ⇒ 用 `add_key` 喷（**长度精确 240，落 kmalloc-256，持久**）；
- 失败（`ENOSYS`/`EACCES`）⇒ 用 AF_UNIX `sendmsg` 的 skb 数据块，
  先扫正文长度 `{64,128,192,224,240}`，用 `/proc/slabinfo` 或崩溃行为判断落点。

### 3.2 把 `spray_msgs()` 换掉

`audit/probe/cve_2026_64560_spray.c` 里 **只改这 40 行**：

```c
static int spray_msgs(int n) { ... msgsnd ... }   /* ← 换成 add_key / sendmsg */
```

其余逻辑（child 一次性定时器 + 非 leader exec、helper 里 16 个定时器 + 烧 CPU）保持不变。

### 3.3 触发与判读

- 喷完后再 `timer_create`+`timer_delete`（或烧 CPU 让 `run_posix_cpu_timers()` 走到）：
  - 喷**非法**地址 ⇒ panic 即"命中"；
  - 喷**合法但不同**地址 ⇒ 有机会直接得到 `list_del` 的双写（`prev->next` / `next->prev`）。
- 命中后的收尾（写 `selinux_state+1` / `cred`）见 `docs/07` §12.3。

## 4. 一定要记住的三条

1. **不要再用 `msgsnd`**：本机 `msgget` 直接 `ENOSYS`（`CONFIG_SYSVIPC` 未开或 seccomp 拒）。
2. **`timer_t` 是指针型 id**：传小整数会让内核当指针解引用（探针里曾因此 segfault），
   所以 exec 后不要碰旧 handle（`HANDLE_OPS` 默认 0）。
3. **GhostLock 那条线的结论已定**：`waiter=T-0x190` 纸面三方一致，但真机画不到（20+ 次实验），
   不要回头再试；它需要设备自己的内核镜像才能继续。见 `audit/CONFIRMED-DATA.md`。

## 5. 相关文件

- `docs/07-cve-2026-64560-assessment.md` —— 本 CVE 的完整技术档案（§1~§13）
- `audit/probe/cve_2026_64560_race.c` —— 纯触发探针（v4）
- `audit/probe/cve_2026_64560_spray.c` —— 回收版 v1
- `audit/CONFIRMED-DATA.md` —— 所有已验证数据（换 CVE 时先看这个）
