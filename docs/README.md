# 文档索引

| 文件 | 内容 | 重要度 |
|---|---|:--:|
| [01-kgsl-leak.md](01-kgsl-leak.md) | CVE-2022-25664 泄漏完整推导、跨 6 次开机的 slide 验证、`dma_fence` 实测布局 | ⭐⭐⭐ |
| [02-integration.md](02-integration.md) | 接入 GhostLock 的过程、4 个 bug 的修法、写测试结果 | ⭐⭐ |
| [03-full-handoff.md](03-full-handoff.md) | **31 节完整技术档案**：所有实验、所有排除的假设、最终结论 | ⭐⭐⭐⭐⭐ |
| [04-next-steps.md](04-next-steps.md) | 后续路线、进度表、下次开工清单、风险评估 | ⭐⭐⭐⭐ |

## 阅读顺序

1. 先看根目录 [README.md](../README.md) 了解全貌
2. 想知道「为什么卡住」→ [03-full-handoff.md](03-full-handoff.md) 第 25~31 节
3. 想继续做 → [04-next-steps.md](04-next-steps.md)
4. 想复现泄漏 → [01-kgsl-leak.md](01-kgsl-leak.md)
