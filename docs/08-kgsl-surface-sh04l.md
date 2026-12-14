# 08 —— SH-04L kgsl 攻击面实测（shell / uid 2000 / SPL 2021-05-01）

> 探针：[`audit/probe/kgsl_surface.c`](../audit/probe/kgsl_surface.c)
> 环境：`4.14.190-perf #5 Mon Apr 26 2021`，`clang 10.0.7`，Enforcing，
> `ro.build.version.security_patch=2021-05-01`，`/dev/kgsl-3d0` 为 `system:system 0666`。

## 1. 为什么要先量这道门

SPL 是 2021-05-01，所以 **2021-06 之后**的所有补丁都不在设备上（这解释了为什么
CVE-2022-25664 的 kgsl `dma_fence` 泄漏在真机上可用）。但"漏洞存在"不等于
"shell 进得去"：kgsl 有大量 ioctl 入口，SELinux/设备状态会在很早的位置就把请求挡掉。
不先量清楚，后面选 CVE 就是盲选。

## 2. ioctl 覆盖表（真机，uid=2000）

| ioctl | nr | 结果 | 备注 |
|---|---|---|---|
| `GETPROPERTY` | 0x02 | `-EINVAL` | 探测用的 `type` 取值不对，不影响后续 |
| `DRAWCTXT_CREATE` | 0x13 | **ok**（`flags=0x12`）→ `ctxt_id=0xc` | 见 §3 |
| `GPUOBJ_ALLOC` | 0x45 | **ok** → `id=2`，`mmapsize=0x1000` | 拿到 `kgsl_mem_entry` |
| `GPUOBJ_INFO` | 0x47 | **ok** → `gpuaddr=0x500030000` | 可回读 GPU VA |
| `GPU_COMMAND` | 0x4A | **ok**（`numcmds=0`） | 命令提交放行 |
| `SPARSE_PHYS_ALLOC` | 0x50 | `-ENOTSUPP`(524) | 见 §4 |
| `SPARSE_VIRT_ALLOC` | 0x52 | `-ENOTSUPP`(524) | 同上 |
| `GPUOBJ_FREE` | 0x46 | ok | |
| `DRAWCTXT_DESTROY` | 0x14 | ok | |

打开设备本身没有任何 SELinux 拒绝，说明 shell 域对 `gpu_device` 是放行的。

## 3. `DRAWCTXT_CREATE` 为什么一开始 `EINVAL`

`drivers/gpu/msm/adreno_drawctxt.c`：

```c
	/* We no longer support legacy context switching */
	if ((local & KGSL_CONTEXT_PREAMBLE) == 0 ||
		(local & KGSL_CONTEXT_NO_GMEM_ALLOC) == 0) {
		KGSL_DEV_ERR_ONCE(device, "legacy context switch not supported\n");
		return ERR_PTR(-EINVAL);
	}
```

`KGSL_CONTEXT_NO_GMEM_ALLOC = 0x2`、`KGSL_CONTEXT_PREAMBLE = 0x10` ⇒ **`flags = 0x12`**
才建得出上下文。`flags=0` 一律 EINVAL，跟 SELinux 无关。

这一条很关键：拿到上下文之后 `GPU_COMMAND` 才有意义，而命令提交是 kgsl 大多数
有堆操作 bug 的前置条件。

## 4. sparse / VBO 路径结构性不可用

```c
long kgsl_ioctl_sparse_phys_alloc(...)
{
	if (!(device->flags & KGSL_FLAG_SPARSE))
		return -ENOTSUPP;      /* 524 */
```

设备侧 `KGSL_FLAG_SPARSE` 没置位 ⇒ `SPARSE_PHYS_ALLOC` / `SPARSE_VIRT_ALLOC` /
`SPARSE_BIND` 全部直接返回 `-ENOTSUPP`，`_sparse_add_to_bind_tree()`、
`memdesc->cur_bindings`、`entry->bind_tree` 这些代码**根本走不到**。

⇒ Qualcomm KGSL "reclaimed / in-reclaim objects can still be mapped into VBOs"
（`vbo_count` 补丁，2023+）这类缺陷在这台机器上**不可达**，不用再考虑。

## 5. `sizeof(struct kgsl_mem_entry)` ≈ 0x138 = 312 ⇒ kmalloc-512

```
kref refcount            0x00 (4)
struct kgsl_memdesc      0x08 (0x88)
  pagetable/hostptr/hostptr_count/useraddr/gpuaddr/physaddr/size/mapsize/
  pad_to/priv/sgt/ops/flags/dev/attrs/pages/page_count/cur_bindings
void *priv_data          0x90
struct rb_node node      0x98 (0x18)
unsigned int id          0xb0
struct kgsl_process_private *priv  0xb8
int pending_free         0xc0
char metadata[65]        0xc4
struct work_struct work  0x108 (0x20)
spinlock_t bind_lock     0x128
struct rb_root bind_tree 0x130
```

⇒ 一旦要在 kgsl 线上做回收，喷的对象要落在 **kmalloc-512**。
现有 `sendmsg`/`msg_control` 喷法只要把 `msg_controllen` 调到 ~500 即可复用
（每 socket 受 `optmem_max=20480` 限制 ⇒ 约 40 个/线程，仍然一线程一 socket）。

## 6. 现在能打什么

**可达**：`GPUOBJ_ALLOC / INFO / FREE / IMPORT / SET_INFO`、`GPUMEM_*`、
`SYNSOURCE_*`、`CFF_SYNC_GPUOBJ`、`GPU_COMMAND`（有上下文）、`SUBMIT_COMMANDS`。

**不可达**：sparse / VBO 绑定树（`KGSL_FLAG_SPARSE` 未置位）、
以及任何需要 `KGSL_CONTEXT_SECURE` 的路径（MMU 未 secured ⇒ `-EOPNOTSUPP`）。

**结论**：下一条线应该在 "IMPORT / MAP_USER_MEM / 命令提交 + `kgsl_mem_entry`
生命周期" 这个交集里选，且必须挑 2021-06 之后才修的缺陷。

## 7. kmalloc-512 两条喷法实测（`probe/kgsl512_spray.c`）

```
[512] mode=both threads=32 dwell=10 dur=1500ms
[512] gpu live-limit=8192 (数组上限，不是内核上限)
[512] gpu churn=14501 fails=0 in 1500ms      ≈ 9.7k 次/秒
[512] ctl  allocs=15232                      ≈ 10k 次/秒（32 线程 × 10ms 驻留）
```

| 喷法 | 优点 | 限制 |
|---|---|---|
| `IOCTL_KGSL_GPUOBJ_ALLOC/FREE` | 直接是 `kgsl_mem_entry`，**一次可同时持有 ≥8192 个**，每个都有确定 GPU VA | 内容不可控 |
| `sendmsg`/`msg_control` 500B | 内容 100% 可控 | 每 socket 约 40 个（`optmem_max`），靠线程数堆 |

⇒ 回收 `kgsl_mem_entry` 时：前者大面积占位，后者铺内容。

## 8. 排除项与相邻面（2026-12-14 续）

| 候选 | 判定 | 依据 |
|---|---|---|
| CVE-2021-39648 | **排除** | 它属于 `usb: gadget: configfs` 的堆泄露，跟 kgsl 无关（4.14.215 才修） |
| KGSL sparse/VBO 类（`vbo_count`） | **不可达** | `KGSL_FLAG_SPARSE` 未置位 ⇒ `-ENOTSUPP` |
| CVE-2020-11239（import 失败路径） | **已修** | `unmap:` 分支已回填 `kgsl_destroy_ion()` |
| `GPUOBJ_FREE_ON_EVENT`（timestamp/fence） | 引用计数是平衡的 | `set_pend` + ioctl 尾部 `put` + 事件回调 `put`；`process_release_memory` 见 `pending_free=1` 会跳过 put |

### binder 面（新）

`probe/binder_probe.c` 真机结果：

```
/dev/binder      open ok, VERSION ret=0 proto=8, mmap=ok
/dev/hwbinder    open ok, VERSION ret=0 proto=8, mmap=ok
/dev/vndbinder   open errno=13 (Permission denied)
```

⇒ shell 域**能开 binder 且能 mmap**（`BC_*` 还需要按协议补齐 handle/节点，本轮只验证到门开着）。
binder 的 `binder_node`/`binder_ref`/`binder_transaction_buffer` 都是 kmalloc 对象，
可以和上面那套 kmalloc-512/256 喷法接起来。

## 9. binder 协议打通（2026-12-14）

`BC_*` 的编码是**混用**的，这是前两版都 `-EINVAL` 的原因：

| 命令 | 编码 | 值 |
|---|---|---|
| `BC_ENTER_LOOPER` | `_IO('c', 12)`（无负载） | `0x630c` |
| `BC_TRANSACTION` | `_IOW('c', 0, struct binder_transaction_data)` | `0x40406300` |
| `BC_FREE_BUFFER` | `_IOW('c', 3, binder_uintptr_t)` | — |
| `BR_TRANSACTION` | `_IOR('r', 2, struct binder_transaction_data)` | — |

真机（`probe/binder_probe2.c`，`/dev/binder`，fd 用 `O_NONBLOCK` 避免无活时挂住）：

```
[b] dev=/dev/binder fd=3 mmap=ok
[b] BC_ENTER_LOOPER rc=0 used=4
        [br] cmd=0x0000720c @0          ← BR_NOOP，looper 注册成功
[b] BC_ACQUIRE(0) rc=-11               ← 写入被接受，read 无活 ⇒ EAGAIN
[b] BC_TRANSACTION(handle0) rc=-11     ← 事务被接受（含 BINDER_TYPE_BINDER 对象）
[b] drain rc=-11
```

⇒ shell 侧可以：建 looper、向 handle 0 提交带 `flat_binder_object` 的事务
（内核据此为我们创建 `binder_node`），并接管 `BR_*` 队列。
后续要补的一步：事务后延时再读，取 `BR_REPLY` / `BR_FAILED_REPLY`。

## 10. binder 对象级触发器已挂上（2026-12-14）

`probe/binder_objtest.c`：对 servicemanager 提交 `BINDER_TYPE_BINDER/HANDLE/FD`
三种对象，写事务 → 轮询 `BR_*` → 对每个 transaction buffer 做 `BC_FREE_BUFFER`
（即把 `binder_transaction_buffer_release()` 跑一遍）。

```
=== OBJ=0  [o] ENTER_LOOPER rc=0  [o] #0 obj=0 txn rc=0
=== OBJ=1  [o] ENTER_LOOPER rc=0  [o] #0 obj=1 txn rc=0
=== OBJ=2  [o] ENTER_LOOPER rc=0  [o] #0 obj=2 txn rc=0
```

三种对象全部被内核接受，释放路径也跑到，无异常。

### 排除：CVE-2023-20938（binder node refcount UAF）

源码里有修好的标记：

```
grep -c binder_get_node_refs_for_txn  drivers/android/binder.c   → 4
2927: * Return: The target_node with refs taken or NULL if no @node->proc is NULL.
```

⇒ 这条已经带补丁，**排除**。

### 方法学修正（重要）

`binder_get_node_refs_for_txn` 是 2023 年才有的东西，却出现在标注为
2021-04 的源码包里 ⇒ 这个 tarball **包含 CAF 提前合入的补丁**，和
设备上 2021-04-26 的二进制不一定逐行一致。
**从今往后：源码只用来"找候选"，判定必须以真机行为为准。**

## 11. binder_node 属主死亡窗口：200 轮无异常

`probe/binder_node_stress.c`：每轮 fork 子进程 → 发一条带 `BINDER_TYPE_BINDER`
的事务给 handle 0 → 立刻 `_exit()`（`node->proc` 置 NULL，而 servicemanager
仍持有 ref）→ 父进程等待，让 sm 释放 buffer 触发 `binder_dec_node()`。

```
[n] done loops=200 ok=200 fail=0
```

⇒ 这条朴素窗口是关着的（node 由 kref 保护，`binder_dec_node` 在 proc 为 NULL 时
走延迟释放路径）。binder 线的"已知 UAF"到此全部排除：
CVE-2023-20938 有补丁、node 生命周期有 kref、buffer 释放路径跑通且无异常。

## 12. 阶段性判断（2026-12-14 末）

**已确认可达、且都被能力化**：

| 能力 | 状态 |
|---|---|
| KASLR slide | ✅ kgsl `dma_fence` 泄漏（CVE-2022-25664） |
| `current->mm` + slab 页基址 | ✅ KernelSnitch |
| kmalloc-256 可控喷 | ✅ `sendmsg`/`msg_control`，10k/s，驻留可控 |
| kmalloc-512 可控喷 + 大面积占位 | ✅ 同上 + `GPUOBJ_ALLOC`（≥8192 个同驻留） |
| kgsl 命令提交面 | ✅ `DRAWCTXT_CREATE(flags=0x12)` + `GPU_COMMAND` |
| binder 事务环路 | ✅ looper / 事务 / 对象 / buffer 释放 / 读回复 |

**缺的仍然是"一个能踩的洞"**：已知候选在这台机器上都已修补，
而且这个源码包还含 CAF 提前合入（`binder_get_node_refs_for_txn` 就是 2023 的东西），
所以"源码有洞"不等于"设备有洞"，只能真机验证。

下一步只能在三条里选：
1. **自审可达代码**（kgsl `kgsl_mem_entry` 生命周期 / binder `binder_ref` 计数），
   找到新洞 → 接现成的回收能力。成本高、期望值中等。
2. **回到 GhostLock**：现在有 slide + slab 泄漏 + 喷法，重新设计判据（把"panic"
   换成"可控差异"）。成本中，但之前的 20+ 次 panic 表明判据本身要重做。
3. **换设备/换镜像**：拿到设备真实 kernel 镜像后再做符号级比对。成本最高但最干净。

## 13. diff 驱动的结果：kgsl/binder 已与 AOSP 4.14 末期同步（2026-12-14）

构建机能直连 `android.googlesource.com`，于是直接拉最新 4.14 分支
`android-msm-coral-4.14-t-beta-4`（Android 13 时期）做逐文件 diff：

| 文件 | 我们的行数 | 新版行数 | diff 行数 | 结论 |
|---|---|---|---|---|
| `drivers/android/binder.c` | — | 6390 | **3** | 只差 `atomic_inc(&target_proc->tmp_ref)` 等，已同步 |
| `drivers/gpu/msm/kgsl.c` | 5249 | 5296 | 47 | 全是重构（`check_vma` 我们本来就有） |
| `drivers/gpu/msm/kgsl_iommu.c` | 2902 | 2907 | 15 | 已同步 |
| `drivers/gpu/msm/kgsl_drawobj.c` | 1181 | 1168 | 37 | 重构：profiling buffer 校验从手写改成 `kgsl_gpuaddr_in_memdesc()` |
| `drivers/gpu/msm/kgsl_sync.c` | 902 | 902 | **0** | 完全一致 |
| `drivers/gpu/msm/kgsl_pwrctrl.c` | 3509 | 3509 | **0** | 完全一致 |

⇒ **这解释了为什么逐个 CVE 候选都被"已修"打回来**：Sharp 的 4.14 树把 CAF
一直更到了末端，kgsl/binder 这两块和 2024 年的 AOSP 4.14 基本一致。
在这两个文件里找不到"低垂的果实"。

### 下一步方向（换了攻击面）

既然 kgsl/binder 已同步，剩下的价值在**厂商私有的、上游从未审计过的代码**：

- `drivers/staging/android/`（ashmem / ion）——`offsets.h` 里已有 `ashmem_fops` 偏移，
  说明链设计本来就打算用它；
- Sharp 私有驱动（`diag`、`sharp/*`）；
- `drivers/char/diag/`（Qualcomm diag，权限面宽、历史漏洞多）。

方法同样用 diff：把这些目录与 coral 分支逐文件对比，**差异最大的文件 = 最久没人碰的代码**。

## 14. 厂商私有面 diff 结果（2026-12-14 收尾）

同样对 `android-msm-coral-4.14-t-beta-4` 逐文件比：

| 文件 | 我们 | 新版 | diff | 内容性质 |
|---|---|---|---|---|
| `staging/android/ion/ion.c` | 1402 | 1411 | **123** | tracepoint + `kmap` 重构；唯一安全项是 `kmap_cnt == INT_MAX` 溢出护栏（需 2^31 次 kmap，实际不可触发） |
| `staging/android/ashmem.c` | 906 | 918 | 14 | 只加了 lockdep class（`backing_shmem_inode_class`），纯调试 |
| `char/diag/diagchar_core.c` | 4596 | 4609 | 25 | 版权头、`wake_timer`、换行格式，无逻辑差 |
| `staging/android/ion/ion-ioctl.c` | 138 | 138 | **0** | 完全一致 |
| `staging/android/ion/ion_heap.c` | 375 | 375 | **0** | 完全一致 |

### 结论（这条线到此为止）

把这台机器上所有**用户态可达**的驱动都跟 AOSP 4.14 末期比过一遍：

```
kgsl.c 47 / kgsl_iommu.c 15 / kgsl_drawobj.c 37(重构) / kgsl_sync.c 0 / kgsl_pwrctrl.c 0
binder.c 3 / ion.c 123(trace+kmap) / ion-ioctl.c 0 / ion_heap.c 0 / ashmem.c 14(lockdep) / diag 25(格式)
```

**全部"已同步"，没有一个遗留的已知修复缺口。**

这就完整解释了本轮的连续失败：CVE-2020-11239、CVE-2021-39648、CVE-2023-20938、
KGSL VBO、binder node 生命周期…… 逐个都被打回 —— 不是我们查错了，
是**这台设备的 4.14 树被 CAF 一直更到了末端**。

### 现在的真实处境

| 资产 | 状态 |
|---|---|
| KASLR slide、`current->mm`、slab 页基址 | ✅ 可用 |
| kmalloc-256/512 可控喷 + 大规模占位 | ✅ 已验证（10k/s、8192 驻留） |
| kgsl 命令提交面 | ✅ `flags=0x12` + `GPU_COMMAND` |
| binder 完整事务环路 | ✅ looper/对象/buffer 释放/读回复 |
| GhostLock 悬空 `pi_blocked_on` | ✅ 可稳定触发 |
| **可写内核地址 / 任意读** | ❌ 缺 |
| **一个未修的内存安全缺陷** | ❌ 没有（可达面已全部同步） |

后续只有两条现实的路：
1. **自审求新洞**（kgsl/binder 已同步，只能往 Sharp 私有代码或逻辑缺陷方向挖，
   没有先验成功率）；
2. **回到泄漏**：打通"数据侧地址泄漏"，GhostLock 那条悬空 `pi_blocked_on` 立刻就能用。
