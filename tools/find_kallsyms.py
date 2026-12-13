#!/usr/bin/env python3
"""
find_kallsyms.py —— 从裸内核 Image 里手工定位并解析 kallsyms 表

不依赖 vmlinux-to-elf、不依赖调试信息，只用 Image 本体。
这是 SH-04L 项目符号表的**原理性实现**，用来在别的方案失效时兜底，
也用来理解 vmlinux-to-elf 到底做了什么。

用法：
    python find_kallsyms.py <Image> [--find-sym NAME] [--dump-n N]

原理（CONFIG_KALLSYMS_BASE_RELATIVE=y 的 4.14 内核）：
    内核把符号表编进 rodata，由 4 张表组成，按顺序紧邻：
      kallsyms_num_syms      (unsigned long)      符号总数
      kallsyms_offsets       (int32_t[n])         相对基址的偏移
      kallsyms_relative_base (unsigned long)      加回此基址得绝对地址
      kallsyms_names         (u8 流)              压缩符号名
      kallsyms_markers       (u32[m])             每 256 个符号的起始下标
      kallsyms_token_table   (char 流)            256 个 token 串，\\0 分隔
      kallsyms_token_index   (u16[256])           token_table 内偏移

关键识别特征：
    token_table 里通常能找到 'init' / '_' / 'text' / 'dev' 等常见片段，
    且 token_index[0..255] 单调递增，每个都 < token_table 长度。
"""

import struct
import sys

# ---------------------------------------------------------------------------
# 1. 定位 kallsyms_token_table
# ---------------------------------------------------------------------------

def find_token_table(data):
    """
    扫描整个镜像找 kallsyms_token_table。

    判据（三条同时满足才认）：
      a) 从某处开始，连续 256 个 NUL 结尾的短串（每串 1..32 字节）
      b) 这 256 个串的总长 < 0x4000（token_table 很小）
      c) 串里出现至少 5 个常见符号片段（init/exit/dev/_/sys/alloc 等）
    """
    needles = [b'init', b'exit', b'dev', b'sys', b'alloc', b'_', b'cpu', b'mem']
    best = None
    pos = 0
    n = len(data)
    while pos < n - 0x800:
        # 试从 pos 开始解析 256 个串
        off = pos
        ok = True
        strs = []
        for _ in range(256):
            end = data.find(b'\x00', off, off + 40)
            if end < 0:
                ok = False
                break
            strs.append(data[off:end])
            off = end + 1
        if ok and (off - pos) < 0x4000:
            blob = data[pos:off]
            score = sum(1 for s in strs if any(nd in s for nd in needles))
            if score >= 5:
                # 再验：紧跟其后应是 token_index（256 个 u16，单调递增）
                idx_off = off
                if idx_off + 512 <= n:
                    idx = struct.unpack_from('<256H', data, idx_off)
                    mono = all(idx[i] <= idx[i + 1] for i in range(255))
                    if mono and idx[255] < (off - pos):
                        if best is None or score > best[0]:
                            best = (score, pos, off, strs, idx)
        pos += 1
    return best


# ---------------------------------------------------------------------------
# 2. 定位 kallsyms_num_syms / offsets / names
# ---------------------------------------------------------------------------

def find_num_syms(data, token_table_off):
    """
    在 token_table 之前，表格顺序是：
        num_syms, offsets[], relative_base, names[], markers[]
    因此从 token_table 往前找 markers（u32 单调递增数组），
    再往前是 names 流，再往前是 relative_base，再往前一大片是 offsets。

    这里用更稳的判据：num_syms 是一个合理的符号数量（1e4 .. 3e6），
    并且 offsets[] 的第一个元素是 0 或很小的值。
    """
    cands = []
    start = max(0, token_table_off - 0x1000000)
    for pos in range(start, token_table_off - 8, 8):
        val = struct.unpack_from('<Q', data, pos)[0]
        if not (10000 <= val <= 3000000):
            continue
        # 紧跟其后的 int32 数组前几项应当是递增的小偏移
        if pos + 8 + 32 > len(data):
            continue
        first = struct.unpack_from('<8i', data, pos + 8)
        if first[0] < 0 or first[0] > 0x2000:
            continue
        if not all(first[i] <= first[i + 1] for i in range(6)):
            continue
        cands.append((pos, val))
    return cands


# ---------------------------------------------------------------------------
# 3. 解压符号名
# ---------------------------------------------------------------------------

def expand_symbol(data, names_off, name_idx, token_table, token_index):
    """
    kallsyms_expand_symbol():
      第一个字节是跳过长度（符号类型字符数），
      之后每个字节是 token 下标，展开后拼接。
    """
    p = names_off + name_idx
    skipped = data[p]
    p += 1
    out = []
    for _ in range(skipped):
        out.append(chr(data[p]))
        p += 1
    while True:
        t = data[p]
        p += 1
        if t == 0:
            break
        s = token_table[token_index[t]:]
        end = s.find(b'\x00')
        out.append(s[:end].decode('latin-1') if end >= 0 else s.decode('latin-1'))
    return ''.join(out)


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    find_sym = None
    dump_n = 20
    for i, a in enumerate(sys.argv):
        if a == '--find-sym' and i + 1 < len(sys.argv):
            find_sym = sys.argv[i + 1]
        if a == '--dump-n' and i + 1 < len(sys.argv):
            dump_n = int(sys.argv[i + 1])

    data = open(path, 'rb').read()
    print('[*] image: %s  (%#x bytes)' % (path, len(data)))

    tt = find_token_table(data)
    if not tt:
        print('[!] token_table not found')
        return 1
    score, tt_start, tt_end, strs, tidx = tt
    print('[+] kallsyms_token_table @ file %#x .. %#x  (score=%d, %d tokens)'
          % (tt_start, tt_end, score, len(strs)))
    print('    sample tokens: %r' % [s for s in strs[:8] if s])

    cands = find_num_syms(data, tt_start)
    print('[+] num_syms candidates: %d' % len(cands))
    for pos, val in cands[:5]:
        print('    @ %#x -> %d symbols' % (pos, val))
    if not cands:
        return 1

    pos, num = cands[0]
    print('[*] using num_syms=%d @ %#x' % (num, pos))

    offsets_off = pos + 8
    relbase_off = offsets_off + num * 4
    relbase = struct.unpack_from('<Q', data, relbase_off)[0]
    print('[*] kallsyms_relative_base = %#x' % relbase)

    names_off = relbase_off + 8
    print('[*] kallsyms_names @ %#x' % names_off)

    if find_sym:
        print('[*] searching for %r ...' % find_sym)
        idx = 0
        p = names_off
        while idx < num:
            skipped = data[p]
            q = p + 1 + skipped
            while data[q] != 0:
                q += 1
            name = expand_symbol(data, names_off, p - names_off, strs, tidx)
            if name == find_sym:
                off = struct.unpack_from('<i', data, offsets_off + idx * 4)[0]
                addr = relbase + off
                print('[+] FOUND %s' % name)
                print('    index    = %d' % idx)
                print('    offset   = %#x  (rel to %#x)' % (off, relbase))
                print('    address  = %#x' % (addr & 0xFFFFFFFFFFFFFFFF))
                print('    name@file= %#x' % p)
                return 0
            p = q + 1
            idx += 1
        print('[!] not found')
        return 2

    # 默认：dump 前 N 个符号
    print('[*] first %d symbols:' % dump_n)
    p = names_off
    for idx in range(min(dump_n, num)):
        skipped = data[p]
        q = p + 1 + skipped
        while data[q] != 0:
            q += 1
        name = expand_symbol(data, names_off, p - names_off, strs, tidx)
        off = struct.unpack_from('<i', data, offsets_off + idx * 4)[0]
        print('    [%4d] %016x  %s' % (idx, (relbase + off) & 0xFFFFFFFFFFFFFFFF, name))
        p = q + 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
