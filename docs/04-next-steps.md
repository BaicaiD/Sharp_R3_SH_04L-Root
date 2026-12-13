# 后续实现路线与进度表

> 本文回答两个问题：**接下来还需要实现什么**、**现在做到哪一步**。

---

## 一、实现进度表

### 1.1 总体进度

```
模块                进度
────────────────────────────────────────────
数据准备            ▰▰▰▰▰▰▰▰▰▰  100%   ✅
栈载体              ▰▰▰▰▰▰▰▰▰▰  100%   ✅
页内载体            ▰▰▰▰▰▰▰▰▰▰  100%   ✅
写原语              ░░░░░░░░░░    0%   ⬜  需换触发路径
SELinux Permissive  ░░░░░░░░░░    0%   ⬜
cred 提权           ░░░░░░░░░░    0%   ⬜
KernelSU            ░░░░░░░░░░    0%   ⬜
────────────────────────────────────────────
整体                ▰▰▰▰▰▰▱▱▱▱   55%
```

### 1.2 分项明细

| # | 模块 | 进度 | 状态 | 交付物 | 验证方式 |
|---|---|---|:--:|---|---|
| 1 | 内核源码树 | 100% | ✅ | `msm-4.14` + `kars_defconfig` | 编译出 `Image.gz` |
| 2 | 符号表恢复 | 100% | ✅ | 125,751 符号 | 4 层验证通过 |
| 3 | 结构体偏移 | 100% | ✅ | `task_struct`/`cred`/`waiter` | 编译期 `offsetof` |
| 4 | KASLR slide | 100% | ✅ | `slide_kgsl.c` | 6/6 次 2MB 对齐 |
| 5 | 内核栈几何 | 100% | ✅ | `T`/`address`/`waiter` 偏移 | 反汇编双重确认 |
| 6 | `sendmsg` 栈写 | 100% | ✅ | `sendmsg_carrier.c` | 完整执行不崩 |
| 7 | futex 触发 | 100% | ✅ | `sched_setattr ret=0` | consumer 成功 |
| 8 | 页内 fake_task | 100% | ✅ | `kernelsnitch.h` 修复 | `prepare_kernel_page attempt=1` |
| 8.5 | `mm_struct` 泄漏 | 100% | ✅ | 窗口 256 GiB + stride `0x380` | 3/3 成功，偏移整除 |
| 9 | `rb_erase` 写原语 | 0% | ⬜ | — | 依赖 #8 |
| 10 | SELinux Permissive | 0% | ⬜ | — | 依赖 #9 |
| 11 | cred 提权 | 0% | ⬜ | — | 依赖 #9 |
| 12 | KernelSU LKM | 0% | ⬜ | — | 另有签名障碍 |

---

## 二、接下来的工作需要什么

> **2026-12-14 更新**：页这个缺口已经关闭。KernelSnitch 的失败原因不是参数，
> 而是三处常量错误（扫描窗口 6 GiB、对象步长 `0x370`、slab order 靠猜），
> 修复后 `--leak-only` 3/3 成功、`attempt=1`。完整记录见
> [05-kernelsnitch-fix.md](05-kernelsnitch-fix.md)。
>
> 因此下面 §2 的三条「拿页」方案（msg_msg / 无需页的写 / 修 KernelSnitch）
> **第三条已经完成**；剩下要解决的是 `rb_erase` 的**触发路径**而不是页本身。
> `sched_setattr` 路线已被证明走不通（`p->pi_blocked_on == NULL`），
> 应转 msg_msg 那条。详见 05 第 7 节。

### 2.1 唯一的关键缺口：可控内核页

**需求定义**：

| 条件 | 要求 |
|---|---|
| 内容可控 | 能在用户态写入指定字节（尤其 `pi_waiters` 的 16 字节） |
| 地址已知 | 能算出它的内核虚拟地址 |
| 可写 | 内核能对它做 `rb_erase` 的写操作 |
| 大小 | ≥ 0x1000（只要能放 `fake_task` 的 `pi_waiters` 附近字段即可，不一定要 0x8e0） |

> **重要洞察**：其实不一定要放完整 `task_struct`。
> `[10] task = rt_mutex_owner(lock)` 之后只访问：
> `task->pi_lock`(0x8c4)、`task->pi_waiters`(0x8d0)、`task->pi_top_task`(0x8e0)
>
> 如果能让 `owner = X`，使 `X+0x8c4` 落在可控区，
> 那么只需要一块 **0x20 字节**的可控区即可（`X+0x8c4` ~ `X+0x8e8`）。
>
> 或者：**让 owner 指向 `name[]` 附近**，即 `owner = T - 0x8c4 - 偏移`。
> 但这又回到「栈上放不下」的问题。

### 2.2 三条候选方案（按优先级）

#### 方案 1 ⭐ `msg_msg` 堆喷 + 其他泄漏定位

```
msgsnd(qid, buf, size, 0)  →  kmalloc(size) 的内核对象，用户完全控制内容
```

- **内容可控**：✅（消息正文）
- **地址未知**：❌ 需要泄漏

**配套的地址泄漏**：
- kgsl 泄漏只能读 kgsl 页，读不到 `msg_msg`
- 但可以**先获得写原语，再读**（鸡生蛋）
- 或者：用 `msg_msg` 的大小 + `kmalloc` 桶特性做**概率命中**（经典 heap feng shui）

#### 方案 2 ⭐⭐ 寻找「不需要页」的写

`rtmutex.c` 里可能有**无条件 store**，不依赖 `pi_waiters` 可控：

```c
// 例：[12]~[13] 附近
next_lock = task_blocked_on_lock(task);
top_waiter = rt_mutex_top_waiter(lock);
```

**待查**：
- `task->pi_top_task` 是否被无条件写成某个指针
- `rt_mutex_setprio` 是否会写 `task->prio`
- `[11]` 的 `rt_mutex_adjust_prio(task)` 内部是否有可控写

**这是最省力的方向**——如果能找到一个无条件写，完全绕开页的问题。

#### 方案 3 修 KernelSnitch

已修正 2 个参数（`MM_STRUCT_SZ`、窗口），仍失败。剩余嫌疑：

1. **futex 哈希算法**
   ```c
   // 4.14 kernel/futex.c
   static inline struct futex_hash_bucket *futex_hash(union futex_key *key)
   {
       return &futex_queues[hash_long(key->both.word, futex_hashsize_bits)];
   }
   ```
   `hash_long` 的具体实现（`hash_32/hash_64`）在不同架构/配置下不同。
   **需要反汇编 `futex_hash` 或 `futex_wait_setup` 确认。**

2. **futexes 数量**
   代码 `futexes=32768`，可尝试 65536 / 131072。

3. **CPU 噪声**
   尝试 `CONSUMER_CORE` 换核，或用 `SCHED_FIFO`。

4. **cache line 对齐**
   `mm_struct` 的 slab 可能跨 cache line，影响侧信道。

### 2.3 拿到写原语之后（后续工作）

| 步骤 | 内容 | 难度 |
|---|---|---|
| 1 | `selinux_state.enforcing = 0`（单字节写 0） | 低 |
| 2 | `task->cred = init_cred`（8 字节写） | 低 |
| 3 | `task->real_cred = init_cred` | 低 |
| 4 | 处理 `cred->security`（SELinux blob），否则 `u:r:shell:s0` 不变 | 中 |
| 5 | 落地 `su` daemon（不需要 LKM） | 中 |
| 6 | KernelSU LKM（`MODULE_SIG_FORCE=y`，需绕过签名） | **高** |

**注意**：即使拿到 root，KernelSU 仍有一道独立障碍：
```
CONFIG_MODULE_SIG_FORCE=y
```
自编译 LKM 加载不了，签名根在设备内拿不到。
**替代**：直接用 `su` daemon 落地，不需要加载模块。

---

## 三、下次开工清单

### 3.1 环境检查（5 分钟）

```bash
# 设备
adb devices                          # 应看到 SH-04L

# SSH（Windows 上必须先 cd）
cd /d/Google/dsh-ssh && ssh -i ./sh04l_kbuild_key \
  -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null ricewine@192.168.159.128 'echo OK'

# 符号表
ls ~/sym/kernel.elf                  # 47,928,582 字节 / 125,751 符号
```

### 3.2 第一步：查无条件 store（方案 2）

```bash
# 在 Linux 侧
K=~/sh04l_work/SH-04L_030000/LINUX/android/kernel/msm-4.14

# 看 [11] 之后到 [13] 之间所有写操作
sed -n '700,780p' $K/kernel/locking/rtmutex.c

# 看 rt_mutex_adjust_prio / rt_mutex_setprio 的实现
grep -n "rt_mutex_adjust_prio\|rt_mutex_setprio" -A 30 $K/kernel/locking/rtmutex.c
```

**目标**：找一个不依赖 `lock->waiters` 内容的写操作。

### 3.3 第二步：如果方案 2 无果，反汇编 futex_hash

```bash
cd ~/sym
aarch64-linux-gnu-objdump -d --start-address=$(nm kernel.elf | awk '$3=="futex_hash"{print "0x"$1}') \
  --stop-address=... kernel.elf
```

### 3.4 编译与测试命令

```bash
# 编译
cd /d/Google/dsh-ssh && ssh -i ./sh04l_kbuild_key \
  -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null ricewine@192.168.159.128 '
P=/mnt/google/Sharp/kagerou/Kagerou-main/poc
CC=~/android-ndk/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang
cd $P && $CC -O2 -w -Isrc/core -Isrc/devices \
  -DTARGET_CONFIG_H=\"sh04l/target.h\" -DUSE_SENDMSG_CARRIER=1 \
  -fPIE -pie -pthread \
  src/core/main.c src/core/util.c src/core/slide.c src/core/slide_kgsl.c \
  src/core/fops.c src/core/pipe_physrw.c src/core/root.c src/core/miniadb.c \
  src/core/umh_root.c src/core/sendmsg_carrier.c src/core/kstack.c \
  -o /mnt/google/Sharp/SH-04L_030000/android/ghostlock-sh04l'

# 取 slide
IP=$(adb shell '/data/local/tmp/gl04 --kstack-dump 2>&1 | grep -o "ip=0x[0-9a-f]*" | grep c94 | head -1 | cut -d= -f2')
# slide = ip - 0x3c94 - 0xffffff8008080000

# 跑（后台，日志落盘）
adb shell 'cd /data/local/tmp && nohup env KASLR_SLIDE=<slide> IMAGE_DELTA=-0x800 \
  ./gl04 --stack-probe > sp.log 2>&1 &'
sleep 180 && adb shell 'tail -20 /data/local/tmp/sp.log'

# 设备恢复
for i in $(seq 1 40); do
  d=$(adb devices 2>/dev/null | grep -c "357787090909137	device")
  [ "$d" -gt 0 ] && { echo "back"; break; }; sleep 5
done
```

### 3.5 调试开关速查

| 变量 | 作用 |
|---|---|
| `SKIP_SENDMSG=1` | 只发 futex，不发 sendmsg |
| `STACK_BAIL=1` | owner=0，chain 在 [9] 早退 |
| `STACK_NOERASE=1` | pi_tree 自环，跳过 rb_erase |
| `STACK_ZERO_WRITE=1` | 零写形状 |
| `OWNER_SELF=0` | 用 empty_zero_page 当 owner |
| `TRIGGER_OWNER=1` | sched_setattr 目标改成 owner 线程 |
| `SMC_NAMELEN=8..128` | sendmsg name 拷贝长度 |
| `SMC_IOVLEN=0..65536` | iov[0] 长度 |
| `FOPS_DEADLINE=<s>` | 拿页超时（默认 180） |
| `FOPS_MAX_ATTEMPTS=<n>` | 拿页尝试次数（默认 24） |

---

## 四、风险与预期

### 4.1 技术风险

| 风险 | 影响 | 缓解 |
|---|---|---|
| KernelSnitch 不可修 | 页内载体彻底不可用 | 走方案 1/2 |
| 4.14 的 chain 无可用无条件写 | 方案 2 落空 | 走方案 1 |
| `msg_msg` 地址不可知 | 方案 1 也卡住 | 需找新泄漏 |
| KernelSU 签名 | 无法加载 LKM | 用 `su` daemon 替代 |

### 4.2 时间预估

| 阶段 | 乐观 | 保守 |
|---|---|---|
| 方案 2 调研（查无条件写） | 2 小时 | 1 天 |
| 方案 1 实现（msg_msg 喷） | 3 天 | 2 周 |
| 修 KernelSnitch | 1 天 | 1 周 |
| 拿到写 → SELinux | 1 小时 | 1 天 |
| cred 提权 | 2 小时 | 1 天 |
| **合计** | **约 1 周** | **约 1 个月** |

### 4.3 成功概率评估

| 方向 | 概率 | 理由 |
|---|---|---|
| 方案 2（无条件写） | 30% | 需要运气，但验证成本低 |
| 修 KernelSnitch | 40% | 参数已修 2 个，剩余可能是哈希算法 |
| 方案 1（msg_msg） | 60% | 经典技术，但需要地址泄漏配套 |
| 整体跑通 | **55%** | 三个方向至少一个能成 |

---

## 五、一句话总结

> **基础设施全部就绪，只差一个「内容可控 + 地址已知」的内核页。**
> 下一步优先查「4.14 的 chain 里是否存在不依赖页的无条件写」——
> 这是成本最低、可能一举绕开所有障碍的方向。
