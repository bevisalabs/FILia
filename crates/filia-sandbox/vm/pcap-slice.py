#!/usr/bin/env python3
"""Copies the frames of one time window out of a pcap file (prototype).

    pcap-slice.py IN OUT T0 T1        (T0, T1: Unix time in seconds, floats)

The shared sink's captures run for the sink's lifetime; a run takes the
frames of its own window. The file is written by QEMU (filter-dump: the
classic microsecond format), the frames come from a hostile guest: only
the record headers are read, every length is checked, nothing is parsed.
"""
import struct, sys

src, dst, t0, t1 = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
with open(src, "rb") as f, open(dst, "wb") as out:
    head = f.read(24)
    if len(head) < 24:
        sys.exit(0)
    magic = struct.unpack("<I", head[:4])[0]
    if magic == 0xA1B2C3D4:
        e, scale = "<", 1e-6
    elif magic == 0xD4C3B2A1:
        e, scale = ">", 1e-6
    elif magic == 0xA1B23C4D:
        e, scale = "<", 1e-9
    else:
        sys.exit(f"not a pcap file: {src}")
    snaplen = struct.unpack(e + "I", head[16:20])[0]
    out.write(head)
    n = 0
    while True:
        rec = f.read(16)
        if len(rec) < 16:
            break
        sec, frac, incl, _orig = struct.unpack(e + "IIII", rec)
        if incl > max(snaplen, 65536) or incl > 1 << 20:
            sys.exit(f"bad record length {incl} in {src}")
        data = f.read(incl)
        if len(data) < incl:
            break
        if t0 <= sec + frac * scale <= t1:
            out.write(rec + data); n += 1
print(n)
