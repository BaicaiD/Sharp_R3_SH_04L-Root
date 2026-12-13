#!/usr/bin/env python3
"""Reuse the project's kallsyms parser to dump ALL symbols into a text file."""
import struct, sys, importlib.util, os

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "fk", os.path.join(here, "..", "tools", "find_kallsyms.py"))
fk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fk)

path = sys.argv[1]
out = sys.argv[2]
data = open(path, 'rb').read()
score, tt_start, tt_end, strs, tidx = fk.find_token_table(data)
cands = fk.find_num_syms(data, tt_start)
pos, num = cands[0]
offsets_off = pos + 8
relbase_off = offsets_off + num * 4
relbase = struct.unpack_from('<Q', data, relbase_off)[0]
names_off = relbase_off + 8
print("num=%d relbase=%#x names=%#x" % (num, relbase, names_off))

rows = []
p = names_off
idx = 0
while idx < num:
    skipped = data[p]
    q = p + 1 + skipped
    while data[q] != 0:
        q += 1
    name = fk.expand_symbol(data, names_off, p - names_off, strs, tidx)
    off = struct.unpack_from('<i', offsets_off + idx * 4)[0]
    rows.append((relbase + off, name))
    p = q + 1
    idx += 1

with open(out, 'w', encoding='utf-8') as f:
    for a, n in rows:
        f.write("%016x %s\n" % (a & 0xFFFFFFFFFFFFFFFF, n))
print("wrote", len(rows), "symbols ->", out)
