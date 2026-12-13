# tools

## find_kallsyms.py

从裸 arm64 `Image` 手工解析 kallsyms，**不依赖 vmlinux-to-elf**。

```bash
python3 find_kallsyms.py kernel_extract.bin --find-sym init_task
python3 find_kallsyms.py kernel_extract.bin --dump-n 20
```

### 原理

`CONFIG_KALLSYMS_BASE_RELATIVE=y` 的内核把符号表编进 rodata，四张表紧邻：

```
kallsyms_num_syms      (u64)         符号总数
kallsyms_offsets       (int32[n])    相对基址的偏移
kallsyms_relative_base (u64)         加回得绝对地址
kallsyms_names         (u8 流)       压缩符号名
kallsyms_markers / token_table / token_index
```

绝对地址 = `KIMAGE_TEXT_BASE + offsets[i]`

### SH-04L 实测

```
kallsyms_offsets @ file 0x1880600
num_syms = 125751
offsets[54218] = 0x172a298  →  kgsl_syncsource_fence_ops ✓
```
