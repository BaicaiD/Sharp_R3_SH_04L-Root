#!/usr/bin/env python3
"""patch_ko_stubs - 4.14 内核 LKM 符号绝对化（模块内跳转桩版）

与 kopatch.c / Kagerou patch_ko.py 的区别：
  旧方案把所有未定义符号改成 SHN_ABS = kbase + off。在 4.14 arm64 上，
  CALL26 到 SHN_ABS 必然溢出 ±128MB，触发 module-plts.c 的 PLT veneer；
  BakaSU 编译采用 MOVW_UABS_G0/G1/G2/G3 绝对地址寻址，内核 PLT 分配/
  重定位顺序与 4.14 的简化实现不兼容，导致调用返回时 x30/w0 被破坏。

本方案改为：为每个未定义函数符号在 .ko 末尾追加一条 16 字节的绝对跳转桩
（MOVN/MOVK/MOVK/BR x16，与 4.14 get_plt_entry 同构，但驻留在模块自己的
.text 类可执行段中），把符号重新定义为该桩地址。于是：
  - 模块对内核函数的调用全部是模块内短跳转（<128MB），不走内核 PLT；
  - 没有 SHN_UNDEF，模块加载器完全跳过导出表与 CRC 检查；
  - 每次开机只需按新的 kbase 重新生成桩并签名（顺序：先补丁后签名）。

用法: patch_ko_stubs.py <in.ko> <syms.txt> <kbase_hex> <out.ko>
  syms.txt 每行 "<name> <offset_from__text_hex>"
"""
import struct
import sys

SHN_UNDEF = 0
SHN_ABS = 0xFFF1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4


def rd16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def rd32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def rd64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def wr16(b, o, v):
    struct.pack_into("<H", b, o, v)


def wr32(b, o, v):
    struct.pack_into("<I", b, o, v)


def wr64(b, o, v):
    struct.pack_into("<Q", b, o, v)


def plt_entry(val):
    """arch/arm64/include/asm/module.h get_plt_entry() 等价指令序列"""
    return struct.pack(
        "<IIII",
        0x92800010 | ((~val & 0xFFFF) << 5),
        0xF2A00010 | (((val >> 16) & 0xFFFF) << 5),
        0xF2C00010 | (((val >> 32) & 0xFFFF) << 5),
        0xD61F0200,
    )


def main():
    if len(sys.argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    in_ko, syms_path, kbase_s, out_ko = sys.argv[1:]
    kbase = int(kbase_s, 16)
    syms = {}
    for line in open(syms_path, encoding="utf-8", errors="replace"):
        p = line.split()
        if len(p) >= 2:
            try:
                syms[p[0]] = int(p[1], 16)
            except ValueError:
                pass

    d = bytearray(open(in_ko, "rb").read())
    if d[:4] != b"\x7fELF" or d[4] != 2 or d[5] != 1:
        print("not ELF64 LE", file=sys.stderr)
        return 1

    e_shoff = rd64(d, 0x28)
    e_shentsize = rd16(d, 0x3A)
    e_shnum = rd16(d, 0x3C)
    e_shstrndx = rd16(d, 0x3E)

    def sh(i):
        o = e_shoff + i * e_shentsize
        return struct.unpack_from("<IIQQQQIIQQ", d, o)

    def set_sh(i, t):
        struct.pack_into("<IIQQQQIIQQ", d, e_shoff + i * e_shentsize, *t)

    # ---- 1. 收集所有未定义且在 syms.txt 中的符号 ----
    # 按重定位类型自动区分：有 CALL26/JUMP26 引用的是函数（生成跳转桩），
    # 其余是全局数据符号（selinux_state/init_mm/...，必须 SHN_ABS 绝对地址）。
    targets = []
    data_syms = []
    missing = []
    symtab_idx = None
    idx2name = {}
    for i in range(e_shnum):
        s = sh(i)
        if s[1] != SHT_SYMTAB:
            continue
        symtab_idx = i
        stroff = sh(s[6])[4]
        entsize = s[9] or 24
        for k in range(s[5] // entsize):
            so = s[4] + k * entsize
            st_name, _info, _other, st_shndx, _val, _sz = struct.unpack_from("<IBBHQQ", d, so)
            idx2name[k] = None
            if st_shndx != SHN_UNDEF or st_name == 0:
                continue
            end = d.index(b"\0", stroff + st_name)
            name = d[stroff + st_name:end].decode("ascii", "replace")
            if name in syms:
                idx2name[k] = name
                targets.append((so, name, syms[name]))
            else:
                missing.append(name)
    if symtab_idx is None:
        print("no symtab", file=sys.stderr)
        return 1
    if missing:
        print("UNRESOLVED:", sorted(set(missing)), file=sys.stderr)
        return 3

    branch_syms = set()
    for i in range(e_shnum):
        s = sh(i)
        if s[2] != 4:  # SHT_RELA
            continue
        rels = d[s[4]:s[4] + s[5]]
        for off in range(0, len(rels), 24):
            r_info = struct.unpack_from("<Q", rels, off + 8)[0]
            r_type = r_info & 0xFFFFFFFF
            if r_type in (283, 282):  # R_AARCH64_CALL26 / JUMP26
                name = idx2name.get(r_info >> 32)
                if name:
                    branch_syms.add(name)
    func_targets = [t for t in targets if t[1] in branch_syms]
    data_syms = [t for t in targets if t[1] not in branch_syms]
    targets = func_targets

    # ---- 2. 在文件末尾追加 .ksu_stubs 名称到 shstrtab ----
    shstr = list(sh(e_shstrndx))
    name_off = shstr[5]
    old_shstr = bytes(d[shstr[4]:shstr[4] + shstr[5]])
    d.extend(old_shstr + b".ksu_stubs\0")
    shstr[4] = len(d) - (shstr[5] + 11)
    shstr[5] += 11
    set_sh(e_shstrndx, tuple(shstr))

    # ---- 3. 追加跳转桩数据 ----
    while len(d) % 16:
        d.append(0)
    stub_file_off = len(d)
    for _so, _name, off in targets:
        d.extend(plt_entry(kbase + off))
    stub_size = 16 * len(targets)

    # ---- 4. 在文件末尾重建完整 section header 表（旧表 + 新表项）----
    old_sht = bytes(d[e_shoff:e_shoff + e_shnum * e_shentsize])
    while len(d) % 8:
        d.append(0)
    new_idx = e_shnum
    new_sh = (
        name_off,              # sh_name
        1,                     # SHT_PROGBITS
        SHF_ALLOC | SHF_EXECINSTR,  # sh_flags
        0,                     # sh_addr
        stub_file_off,         # sh_offset
        stub_size,             # sh_size
        0, 0, 4, 0,            # link, info, addralign, entsize
    )
    new_sht_off = len(d)
    d.extend(old_sht + struct.pack("<IIQQQQIIQQ", *new_sh))
    wr64(d, 0x28, new_sht_off)
    wr16(d, 0x3C, e_shnum + 1)

    # ---- 5. 函数符号 -> .ksu_stubs 桩；数据符号 -> SHN_ABS 绝对地址 ----
    for i, (so, name, _off) in enumerate(targets):
        wr16(d, so + 6, new_idx)
        wr64(d, so + 8, i * 16)
    for so, name, off in data_syms:
        wr16(d, so + 6, SHN_ABS)
        wr64(d, so + 8, kbase + off)

    open(out_ko, "wb").write(d)
    print(f"patched {len(targets)} funcs -> .ksu_stubs, {len(data_syms)} data -> SHN_ABS "
          f"(kbase={kbase:#x}, stub_size={stub_size}, out={len(d)} bytes)",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
