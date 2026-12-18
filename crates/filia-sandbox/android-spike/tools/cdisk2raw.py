#!/usr/bin/env python3
"""Convert a crosvm composite disk (Cuttlefish's os_composite.img, persistent_composite.img)
into one sparse raw disk image that any QEMU can open (FILia's own launcher, variant B).

A composite disk is the magic b"composite_disk\\x1d" followed by a protobuf:
  1: version (varint)
  2: repeated ComponentDisk { 1: file_path (string), 2: offset (varint), 3: rw capability }
  3: length (varint)
Each component file is copied to its offset; all-zero blocks are skipped (sparse output).

Usage: cdisk2raw.py COMPOSITE OUT [OLD_PREFIX=NEW_PREFIX ...]
The prefixes remap component paths (they are absolute paths of the machine that assembled
the disk, e.g. /work=/home/u/state/work).
"""
import os
import struct
import sys

MAGIC = b"composite_disk\x1d"
BLOCK = 1 << 20


def varint(b, i):
    v = s = 0
    while True:
        c = b[i]
        i += 1
        v |= (c & 0x7F) << s
        s += 7
        if c < 0x80:
            return v, i


def fields(b):
    i = 0
    while i < len(b):
        key, i = varint(b, i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, i = varint(b, i)
        elif wt == 2:
            n, i = varint(b, i)
            v = b[i:i + n]
            i += n
        elif wt == 1:
            v = b[i:i + 8]; i += 8
        elif wt == 5:
            v = b[i:i + 4]; i += 4
        else:
            raise ValueError(f"wire type {wt}")
        yield num, v


SPARSE_MAGIC = 0xED26FF3A


def sparse_size(path):
    """the expanded size of an Android sparse image, or None for a plain file"""
    with open(path, "rb") as f:
        h = f.read(28)
    if len(h) < 28 or struct.unpack("<I", h[:4])[0] != SPARSE_MAGIC:
        return None
    _, _, _, _, _, blk, blocks, _, _ = struct.unpack("<IHHHHIIII", h)
    return blk * blocks


def copy_sparse(path, out, off):
    """expand an Android sparse image (RAW, FILL, DONT_CARE, CRC32 chunks) at off; returns bytes written"""
    written = 0
    with open(path, "rb") as f:
        magic, _, _, fhs, chs, blk, _, chunks, _ = struct.unpack("<IHHHHIIII", f.read(28))
        f.seek(fhs)
        pos = off
        for _ in range(chunks):
            ctype, _, nblk, total = struct.unpack("<HHII", f.read(12))
            f.seek(chs - 12, 1)
            size = nblk * blk
            if ctype == 0xCAC1:                       # raw
                left = size
                while left:
                    b = f.read(min(BLOCK, left))
                    if b.count(0) != len(b):
                        out.seek(pos + size - left); out.write(b); written += len(b)
                    left -= len(b)
            elif ctype == 0xCAC2:                     # fill (4-byte pattern)
                pat = f.read(4)
                if pat != b"\0\0\0\0":
                    chunk = pat * (BLOCK // 4); left = size
                    while left:
                        n = min(BLOCK, left)
                        out.seek(pos + size - left); out.write(chunk[:n]); written += n; left -= n
            elif ctype == 0xCAC3:                     # don't care
                pass
            elif ctype == 0xCAC4:                     # crc32
                f.read(4)
            else:
                raise ValueError(f"{path}: chunk type {ctype:#x}")
            pos += size
    return written


def main():
    src, dst = sys.argv[1], sys.argv[2]
    remap = [a.split("=", 1) for a in sys.argv[3:]]
    data = open(src, "rb").read()
    if not data.startswith(MAGIC):
        sys.exit(f"{src}: not a composite disk")
    comps, length = [], None
    for num, v in fields(data[len(MAGIC):]):
        if num == 2:
            c = dict(fields(v))
            path = c[1].decode()
            for old, new in remap:
                if path.startswith(old):
                    path = new + path[len(old):]
            comps.append((c.get(2, 0), path))
        elif num == 3:
            length = v
    comps.sort()
    with open(dst, "wb") as out:
        out.truncate(length)
        for k, (off, path) in enumerate(comps):
            end = comps[k + 1][0] if k + 1 < len(comps) else length
            ssize = sparse_size(path)
            size = ssize if ssize is not None else os.path.getsize(path)
            if off + size > end:
                sys.exit(f"{path}: {size} bytes do not fit at {off} (next part at {end})")
            written = 0
            if ssize is not None:   # Android sparse image (super.img): crosvm reads it natively
                written = copy_sparse(path, out, off)
                print(f"{off:>12} {size:>12} {written:>12} {path} (sparse image expanded)")
                continue
            with open(path, "rb") as f:
                pos = off
                while True:
                    blk = f.read(BLOCK)
                    if not blk:
                        break
                    if blk.count(0) != len(blk):
                        out.seek(pos)
                        out.write(blk)
                        written += len(blk)
                    pos += len(blk)
            print(f"{off:>12} {size:>12} {written:>12} {path}")
    print(f"{dst}: {length} bytes, {len(comps)} parts")


if __name__ == "__main__":
    main()
