#!/usr/bin/env python3
"""Read-only: list logical partitions in a raw (unsparsed) super.img and the fs magic of each."""
import struct, sys
f = open(sys.argv[1], 'rb')
f.seek(4096); g = f.read(52)
magic, gsz = struct.unpack_from('<II', g, 0)
assert magic == 0x616c4467, hex(magic)
md_max, slots, lbs = struct.unpack_from('<III', g, 40)
f.seek(4096 + 4096*2)               # primary metadata slot 0
h = f.read(256)
assert struct.unpack_from('<I', h)[0] == 0x414C5030
hdr_sz = struct.unpack_from('<I', h, 8)[0]
tables_sz = struct.unpack_from('<I', h, 44)[0]
f.seek(4096 + 4096*2 + hdr_sz); t = f.read(tables_sz)
def desc(off): return struct.unpack_from('<III', h, off)   # offset, num, entry_size
P, E = desc(80), desc(92)
ext = [struct.unpack_from('<QIQI', t, E[0] + i*E[2]) for i in range(E[1])]
for i in range(P[1]):
    o = P[0] + i*P[2]
    name = t[o:o+36].split(b'\0')[0].decode()
    attrs, first, num, grp = struct.unpack_from('<IIII', t, o+36)
    size = sum(ext[first+j][0] for j in range(num)) * 512
    fs = '-'
    if num and ext[first][1] == 0:
        start = ext[first][2] * 512
        f.seek(start + 1024); b = f.read(0x40)
        if struct.unpack_from('<I', b, 0)[0] == 0xE0F5E1E2: fs = 'erofs'
        elif struct.unpack_from('<H', b, 0x38)[0] == 0xEF53: fs = 'ext4'
        else:
            f.seek(start + 1024); m = struct.unpack('<I', f.read(4))[0]
            fs = 'f2fs' if m == 0xF2F52010 else 'unknown'
    print(f'{name:24s} {size/2**20:9.1f} MiB  {fs}')
