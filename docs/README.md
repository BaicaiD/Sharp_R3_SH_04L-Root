# 文档索引

| 文件 | 内容 |
|---|---|
| [11-lsp-chain.md](11-lsp-chain.md) | **新链权威文档（已打通 root）**：sigreturn vregs 载体 + rb_erase 写原语 + ashmem fops 重定向 + configfs 任意读写；全部实测偏移、推导、调试方法与踩坑清单 |

走不通的路线（旧 ghostlock 链、KernelSnitch 页泄漏、pselect 载体、CVE-2026-64560 评估等）
的完整研究档案（原 docs/01..10 与 audit/）已归档到 **`old` 分支**，main 不再保留。

## 阅读顺序

1. 根目录 [README.md](../README.md) 了解全貌与快速开始
2. 想复现 / 移植 / 改偏移 → [11-lsp-chain.md](11-lsp-chain.md)
3. 想知道旧路线为什么走不通 → 切到 `old` 分支看 docs/03-full-handoff.md 等