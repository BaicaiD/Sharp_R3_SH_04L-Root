# 文档索引

| 文件 | 内容 | 重要度 |
|---|---|:--:|
| [01-kgsl-leak.md](01-kgsl-leak.md) | CVE-2022-25664 泄漏完整推导、跨 6 次开机的 slide 验证、`dma_fence` 实测布局 | ⭐⭐⭐ |
| [02-integration.md](02-integration.md) | 接入 GhostLock 的过程、4 个 bug 的修法、写测试结果 | ⭐⭐ |
| [03-pselect-cannot-reach-waiter.md](03-pselect-cannot-reach-waiter.md) | **pselect 载体为什么够不到 waiter**（窗口算术 + 与 sendmsg 对照） | ⭐⭐⭐ |
| [03-full-handoff.md](03-full-handoff.md) | **31 节完整技术档案**：所有实验、所有排除的假设、最终结论 | ⭐⭐⭐⭐⭐ |
| [04-next-steps.md](04-next-steps.md) | 后续路线、进度表、下次开工清单、风险评估 | ⭐⭐⭐⭐ |
| [05-kernelsnitch-fix.md](05-kernelsnitch-fix.md) | **KernelSnitch 修复记录**：8 个 bug、256 GiB 窗口推导、`0x380` 步长 | ⭐⭐⭐⭐⭐ |
| [07-cve-2026-64560-assessment.md](07-cve-2026-64560-assessment.md) | **CVE-2026-64560 适用性评估**：posix-cpu-timers UAF、前提核对、纯触发探针与首轮实测 | ⭐⭐⭐ |
| [06-ghostlock-mechanism.md](06-ghostlock-mechanism.md) | **CVE-2026-43499 真实机制**：`remove_waiter()` 用错 `current`、`pi_blocked_on` 悬空 UAF、四步攻击链 | ⭐⭐⭐⭐⭐ |
| [11-lsp-chain.md](11-lsp-chain.md) | **新链条（已打通 root）**：`sys_rt_sigreturn` vregs 载体 + `rt_mutex_dequeue/rb_erase` 写 + ashmem fops 重定向 + configfs 任意读写；含全部实测偏移、调试方法与踩坑清单 | ⭐⭐⭐⭐⭐ |

## 阅读顺序

1. 先看根目录 [README.md](../README.md) 了解全貌
2. **想知道现在怎么打通的** → [11-lsp-chain.md](11-lsp-chain.md)
3. 想知道「为什么旧链卡住」→ [03-full-handoff.md](03-full-handoff.md) 第 25~31 节
4. 想继续做 → [04-next-steps.md](04-next-steps.md)
5. 想复现泄漏 → [01-kgsl-leak.md](01-kgsl-leak.md)
6. 想知道 KernelSnitch 怎么修好的 → [05-kernelsnitch-fix.md](05-kernelsnitch-fix.md)
7. 想知道漏洞本身的机制 → [06-ghostlock-mechanism.md](06-ghostlock-mechanism.md)
