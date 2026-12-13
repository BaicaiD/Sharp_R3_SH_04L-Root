#!/usr/bin/env python3
"""scan2.py —— 快速版：用 nm 文本符号表 + BL 扫描，找"栈上 copy_from_user"候选

输出列：
  own    = frame - dest_off            （若该函数是 syscall 入口，则深度 = own）
  ioctl  = 0xF0 + frame - dest_off      （若该函数是 unlocked_ioctl handler）
  len    = copy 长度（mov w2, #n 猜出来的）
"""
import sys, struct, re, bisect
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM

ELF = "kernel.elf"
SYMS = "syms.txt"
COPY = {"__arch_copy_from_user", "__arch_copy_to_user"}

def elf_sections(path):
    data = open(path, 'rb').read()
    e_shoff, = struct.unpack_from('<Q', data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 0x3a)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size, link = struct.unpack_from('<IIQQQQI', data, off)
        secs.append((typ, flags, addr, offset, size))
    return data, secs

def exec_map(secs):
    out = []
    for typ, flags, addr, offset, size in secs:
        if typ == 1 and (flags & 0x4) and size:
            out.append((addr, addr + size, offset))
    out.sort()
    return out

def va2off(m, va):
    i = bisect.bisect_right([x[0] for x in m], va) - 1
    if i >= 0 and m[i][0] <= va < m[i][1]:
        return m[i][2] + (va - m[i][0])
    return None

def load_syms(path):
    funcs = []
    for line in open(path, encoding='utf-8', errors='ignore'):
        p = line.split()
        if len(p) < 3:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        funcs.append((a, p[2]))
    funcs.sort()
    return funcs

def main():
    data, secs = elf_sections(ELF)
    emap = exec_map(secs)
    syms = load_syms(SYMS)
    addr2name = {}
    for a, n in syms:
        addr2name.setdefault(a, n)
    starts = [a for a, _ in syms]
    copy_addrs = {a for a, n in syms if n in COPY}
    print("[*] syms=%d copy_targets=%s" % (len(syms), [hex(x) for x in copy_addrs]), flush=True)

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True

    def body(a):
        off = va2off(emap, a)
        if off is None:
            return None
        i = bisect.bisect_right(starts, a) - 1
        nxt = starts[i + 1] if i + 1 < len(starts) else a + 0x400
        return data[off:off + max(4, min(nxt - a, 0x8000))]

    results = []
    checked = 0
    for idx, (a, nm) in enumerate(syms):
        off = va2off(emap, a)
        if off is None:
            continue
        i = bisect.bisect_right(starts, a)
        nxt = starts[i] if i < len(starts) else a + 0x400
        size = min(max(4, nxt - a), 0x8000)
        b = data[off:off + size]
        # 先扫 BL 编码，找指向 copy 的调用
        hits = []
        for k in range(0, len(b) - 3, 4):
            w, = struct.unpack_from('<I', b, k)
            if (w & 0xFC000000) == 0x94000000:
                imm = w & 0x03FFFFFF
                if imm & 0x02000000:
                    imm -= 0x04000000
                t = a + k + (imm << 2)
                if t in copy_addrs:
                    hits.append(k)
        if not hits:
            continue
        checked += 1
        # 反汇编整段（capstone 遇到非法字会自动停，所以按 4 字节逐条推进）
        insns = []
        pos = 0
        while pos < len(b) - 3:
            try:
                one = next(md.disasm(b[pos:pos + 4], a + pos))
            except StopIteration:
                pos += 4
                continue
            insns.append(one)
            pos += 4
        byaddr = {x.address: x for x in insns}
        # 帧大小
        frame = 0
        for x in insns[:6]:
            if x.mnemonic == 'sub' and len(x.operands) == 3 and x.operands[0].reg == 31 \
                    and x.operands[1].reg == 31 and x.operands[2].type == ARM64_OP_IMM:
                frame = x.operands[2].imm
            elif x.mnemonic == 'stp' and x.operands and x.operands[0].reg == 29:
                m = x.operands[2]
                if m.type == ARM64_OP_MEM and m.mem.base == 31 and m.mem.disp < 0:
                    frame = -m.mem.disp
            if frame:
                break
        for k in hits:
            hit_va = a + k
            dest = None
            length = None
            for j in range(len(insns) - 1, -1, -1):
                x = insns[j]
                if x.address >= hit_va:
                    continue
                if x.address < hit_va - 48:
                    break
                if x.mnemonic in ('add', 'sub', 'mov') and x.operands and x.operands[0].reg == 0:
                    if x.mnemonic == 'mov' and len(x.operands) == 2 and x.operands[1].reg == 31:
                        dest = ('sp', 0)
                    elif len(x.operands) == 3 and x.operands[2].type == ARM64_OP_IMM:
                        base, imm = x.operands[1].reg, x.operands[2].imm
                        if base == 31:
                            dest = ('sp', imm if x.mnemonic == 'add' else -imm)
                        elif base == 29:
                            dest = ('fp', imm if x.mnemonic == 'add' else -imm)
                if x.mnemonic == 'mov' and len(x.operands) == 2 and x.operands[0].reg == 2 \
                        and x.operands[1].type == ARM64_OP_IMM:
                    length = x.operands[1].imm
                if dest and length is not None:
                    break
            if not dest:
                continue
            # fp 相对：x29 = entry_sp + (frame - saved) 近似为 entry_sp，把 fp 当作 entry_sp + 0
            if dest[0] == 'sp':
                own = frame - dest[1]
            else:
                own = -dest[1]  # fp ≈ entry sp 附近，保守取 0 + (-imm)
            results.append((own, length, nm, dest, frame))
    results.sort(reverse=True)
    print("\n[*] scanned functions with copy calls: %d, sites: %d" % (checked, len(results)))
    print("=== own depth (T-own), len, func, dest, frame ===")
    for own, ln, nm, dest, frame in results[:50]:
        print("T-0x%03x  len=%-6s %-44s dest=%s%+d frame=0x%x  ioctl_depth=T-0x%03x" %
              (own, ln, nm[:44], dest[0], dest[1], frame, max(0, own - 0xF0)))
if __name__ == '__main__':
    main()
