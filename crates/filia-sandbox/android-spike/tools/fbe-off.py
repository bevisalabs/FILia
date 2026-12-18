#!/usr/bin/env python3
"""FILia Android image preparation: turn off file-based and metadata encryption of
userdata in a prebuilt Cuttlefish super.img, without a source build.

The vendor partition's fstabs (/vendor/etc/fstab.cf.{f2fs,ext4}.{cts,hctr2}) are stored
uncompressed in super.img. Every userdata line carries `fileencryption=...` (FBE) and
`keydirectory=/metadata/vold/metadata_encryption` (metadata encryption). This tool copies
super.img and overwrites exactly those two fs_mgr options in place, with filler of the
same length made of flags the line already has (`,wait`, `,check`). Nothing moves: sizes,
offsets, inodes and SELinux labels stay as they are. The patched blocks no longer match
the vendor hash tree, so the image must boot with a vbmeta that has verity and
verification disabled (avbtool make_vbmeta_image --flags 3; userdebug, unlocked).

Usage: fbe-off.py IN_SUPER OUT_SUPER
Exit 0 and one line per patch; exit 1 if nothing (or something unexpected) was found.
"""
import re
import shutil
import sys

src, dst = sys.argv[1], sys.argv[2]
data = open(src, "rb").read()

# one userdata fstab line: "<dev> /data <type> <mount opts> <fs_mgr flags>\n"
DATA = re.compile(rb" /data (?:ext4|f2fs) ")


class Line:
    def __init__(self, start, text):
        self._start, self._text = start, text

    def start(self):
        return self._start

    def group(self, _):
        return self._text


def lines(buf):
    """userdata fstab lines, found by their ' /data <fs> ' anchor (fast on 2 GB)"""
    for m in DATA.finditer(buf):
        s = buf.rfind(b"\n", max(0, m.start() - 300), m.start()) + 1
        e = buf.find(b"\n", m.end(), m.end() + 2000)
        if s > 0 and e > 0:
            yield Line(s, buf[s:e + 1])
OPT = re.compile(rb",(?:fileencryption=[^,\s]+|keydirectory=[^,\s]+)")


def filler(n):
    """',wait'/',check' repeated to exactly n bytes (n >= 10)."""
    for checks in range(0, n // 6 + 1):
        rest = n - 6 * checks
        if rest >= 0 and rest % 5 == 0:
            return b",check" * checks + b",wait" * (rest // 5)
    raise ValueError(n)


patches = []
for m in lines(data):
    line = m.group(0)
    if b"fileencryption=" not in line and b"keydirectory=" not in line:
        continue
    for o in OPT.finditer(line):
        start = m.start() + o.start()
        patches.append((start, o.group(0), filler(len(o.group(0)))))

if not patches:
    sys.exit("no userdata fstab line with fileencryption=/keydirectory= found")
shutil.copyfile(src, dst)
with open(dst, "r+b") as f:
    for off, old, new in patches:
        assert len(old) == len(new)
        f.seek(off)
        assert f.read(len(old)) == old
        f.seek(off)
        f.write(new)
        print(f"{off}: {old.decode()} -> {new.decode()}")
out = open(dst, "rb").read()
left = sum(len(OPT.findall(m.group(0))) for m in lines(out))
print(f"patched {len(patches)} options; left on userdata fstab lines: {left}")
sys.exit(0 if left == 0 else 1)
