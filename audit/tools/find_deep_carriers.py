#!/usr/bin/env python3
"""find_deep_carriers.py — 在 arm64 vmlinux 里找"用户可控 + 够深"的栈缓冲

思路：
  1. 解析 ELF 符号表 -> 函数表（名字/地址/大小）
  2. 用 capstone 解每个函数序言 -> 栈帧大小
  3. 扫描 BL 指令 -> 调用图；从 SyS_* 根做 DFS 求每个函数的"最大深度"
  4. 在每个函数体内找 bl __arch_copy_from_user，回溯 x0 的来源：
        add x0, sp, #k / add x0, x29, #k / sub x0, x29, #k / mov x0, sp
     得到"用户字节落在 T-多少"以及拷贝长度（mov w2, #n）
  5. 输出：深度 >= 阈值、栈目标、长度 >= 8 的候选

用法: find_deep_carriers.py kernel.elf [--min-depth 0x280]
"""
import sys, struct, re
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM

COPY = {"__arch_copy_from_user", "_copy_from_user", "copy_from_user",
        "__arch_copy_to_user", "_copy_to_user", "copy_to_user"}

def read_elf(path):
    data = open(path, 'rb').read()
    assert data[:4] == b'\x7fELF' and data[4] == 2, "need ELF64"
    e_shoff, = struct.unpack_from('<Q', data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 0x3a)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size, link = struct.unpack_from('<IIQQQQI', data, off)
        secs.append(dict(name=name, type=typ, flags=flags, addr=addr,
                         offset=offset, size=size, link=link))
    shstr = secs[e_shstrndx]
    shstrtab = data[shstr['offset']:shstr['offset'] + shstr['size']]
    for s in secs:
        n = shstrtab[s['name']:].split(b'\0')[0].decode()
        s['sname'] = n
    return data, secs

def load_segments(data, secs):
    """vaddr -> file offset 的映射（按 section 处理即可）"""
    segs = []
    for s in secs:
        if s['type'] == 1 and (s['flags'] & 0x4) and s['size']:   # PROGBITS + EXECINSTR
            segs.append((s['addr'], s['addr'] + s['size'], s['offset'], s['sname']))
    return segs

def va_to_off(segs, va):
    for a, b, off, _ in segs:
        if a <= va < b:
            return off + (va - a)
    return None

def parse_syms(data, secs):
    syms = []
    for s in secs:
        if s['type'] != 2:      # SHT_SYMTAB
            continue
        strtab = secs[s['link']]
        strs = data[strtab['offset']:strtab['offset'] + strtab['size']]
        n = s['size'] // 24
        for i in range(n):
            name, info, other, shndx, value, size = struct.unpack_from(
                '<IBBHQQ', data, s['offset'] + i * 24)
            if (info & 0xf) != 2 or value == 0:   # STT_FUNC
                continue
            nm = strs[name:].split(b'\0')[0].decode(errors='ignore')
            if nm:
                syms.append((value, size if size else 0, nm))
    syms.sort()
    return syms

def func_table(syms):
    """value -> (name, size)；size=0 时用下一个符号地址补"""
    m = {}
    for i, (v, sz, nm) in enumerate(syms):
        if sz == 0:
            nxt = syms[i + 1][0] if i + 1 < len(syms) else v + 4
            sz = max(4, nxt - v)
        m[v] = (nm, sz)
    return m

def frame_size(md, code, addr):
    """序言里对 sp 的总调整量"""
    total = 0
    for ins in md.disasm(code[:4 * 8], addr):
        m = ins.mnemonic
        ops = ins.operands
        if m == 'sub' and len(ops) == 3 and ops[0].type == ARM64_OP_REG and ops[0].reg == 31 \
                and ops[1].type == ARM64_OP_REG and ops[1].reg == 31 and ops[2].type == ARM64_OP_IMM:
            total += ops[2].imm
        elif m == 'stp' and len(ops) == 3 and ops[0].type == ARM64_OP_REG and ops[0].reg == 29:
            mem = ops[2]
            if mem.type == ARM64_OP_MEM and mem.mem.base == 31 and mem.mem.disp < 0:
                total += -mem.mem.disp
            else:
                break
        elif m == 'stp' and len(ops) == 3 and ops[1].type == ARM64_OP_REG and ops[1].reg == 30:
            break
        elif m in ('stp', 'str', 'mov') and ops and ops[0].type == ARM64_OP_REG and ops[0].reg in (29, 30):
            continue
        else:
            break
    return total

def scan(src, md):
    """返回 (callees:set, framesize)"""
    callees = set()
    # BL 直接扫编码，最快
    for i in range(0, len(src) - 3, 4):
        w, = struct.unpack_from('<I', src, i)
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            callees.add(src._addr + i + (imm << 2) if hasattr(src, '_addr') else None)
    return callees

def main():
    path = sys.argv[1]
    min_depth = 0x280
    if '--min-depth' in sys.argv:
        min_depth = int(sys.argv[sys.argv.index('--min-depth') + 1], 0)
    data, secs = read_elf(path)
    segs = load_segments(data, secs)
    syms = parse_syms(data, secs)
    ftab = func_table(syms)
    print("[*] functions: %d, exec sections: %s" % (len(ftab), [s[3] for s in segs]))

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True

    starts = sorted(ftab)
    index = {a: i for i, a in enumerate(starts)}

    # 1) 每个函数的帧大小 + 直接 BL 目标
    frames = {}
    callees = {}
    for a in starts:
        nm, sz = ftab[a]
        off = va_to_off(segs, a)
        if off is None:
            continue
        body = data[off:off + min(sz, 0x2000)]
        frames[a] = frame_size(md, body, a)
        cs = set()
        for i in range(0, len(body) - 3, 4):
            w, = struct.unpack_from('<I', body, i)
            if (w & 0xFC000000) == 0x94000000:
                imm = w & 0x03FFFFFF
                if imm & 0x02000000:
                    imm -= 0x04000000
                tgt = a + i + (imm << 2)
                if tgt in ftab:
                    cs.add(tgt)
        callees[a] = cs

    # 2) 从 syscall 根算最大深度
    roots = [a for a in starts if re.match(r'^(SyS_|__arm64_sys_|compat_SyS_|compat_sys_)', ftab[a][0])]
    print("[*] syscall roots: %d" % len(roots))
    depth = {}
    sys.setrecursionlimit(1000000)

    def dfs(a, stack):
        if a in depth:
            return depth[a]
        if a in stack:
            return 0
        d = 0
        stack.add(a)
        for c in callees.get(a, ()):
            d = max(d, frames.get(c, 0) + dfs(c, stack))
        stack.discard(a)
        depth[a] = d
        return d

    for r in roots:
        dfs(r, set())
    print("[*] depth computed for %d funcs" % len(depth))

    # 3) 找 copy_from_user 的栈目标
    results = []
    for a in starts:
        nm, sz = ftab[a]
        off = va_to_off(segs, a)
        if off is None:
            continue
        body = data[off:off + min(sz, 0x4000)]
        insns = list(md.disasm(body, a))
        for i, ins in enumerate(insns):
            if ins.mnemonic != 'bl':
                continue
            tgt = ins.operands[0].imm if ins.operands else 0
            tname = ftab.get(tgt, ('', 0))[0]
            if tname not in COPY:
                continue
            # 回溯 x0 / w2
            dest = None      # 相对 sp 的偏移
            length = None
            for j in range(i - 1, max(-1, i - 12), -1):
                p = insns[j]
                if dest is None and p.mnemonic in ('add', 'sub', 'mov') and p.operands \
                        and p.operands[0].type == ARM64_OP_REG and p.operands[0].reg == 0:
                    if p.mnemonic == 'mov' and len(p.operands) == 2 and p.operands[1].type == ARM64_OP_REG \
                            and p.operands[1].reg == 31:
                        dest = 0
                    elif len(p.operands) == 3 and p.operands[1].type == ARM64_OP_REG:
                        base = p.operands[1].reg
                        imm = p.operands[2].imm if p.operands[2].type == ARM64_OP_IMM else None
                        if imm is not None and base == 31:              # sp
                            dest = imm if p.mnemonic == 'add' else -imm
                if length is None and p.mnemonic == 'mov' and len(p.operands) == 2 \
                        and p.operands[0].type == ARM64_OP_REG and p.operands[0].reg == 2 \
                        and p.operands[1].type == ARM64_OP_IMM:
                    length = p.operands[1].imm
                if dest is not None and length is not None:
                    break
            if dest is None:
                continue
            D = depth.get(a, 0)
            f = frames.get(a, 0)
            # dest 相对 T 的深度：sp = T - D - f, dest = sp + dest
            depth_from_T = D + f - dest
            results.append((depth_from_T, length, nm, dest, f, D, tname))

    results.sort(reverse=True)
    print("\n=== candidates (depth_from_T, copy_len, func, dest_off_in_frame, frame, caller_depth, api) ===")
    shown = 0
    for r in results:
        if r[0] < min_depth:
            continue
        print("T-0x%03x  len=%-5s %-42s dest=sp%+d frame=0x%x D=0x%x %s" %
              (r[0], r[1] if r[1] is not None else '?', r[2][:42], r[3], r[4], r[5], r[6]))
        shown += 1
        if shown >= 60:
            break
    print("\n[*] total %d stack-copy sites, %d above threshold 0x%x" %
          (len(results), shown, min_depth))

if __name__ == '__main__':
    main()
