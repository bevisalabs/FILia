#!/usr/bin/env python3
# Makes the parity fixtures of the steganalysis tool (vm/stego-detect) and their
# expected model inputs, computed with filia-detect-train's own training code.
# The JPEGs are generated here (synthetic texture, no third-party content).
#   make_fixtures.py --fdt PATH/TO/filia-detect-train OUTDIR
# Needs numpy, jpeglib and Pillow (as filia-detect-train's prep group).
# Expected input of a tile at block (by, bx), exactly as training builds it:
#   prep/shards.py      y = jpeglib.read_dct(path).Y (int16), qt = .qt[0] (uint16)
#   train/m6_jpeg_stego.py GpuTransform: coef = y.float() * qt.float()
# (an int16 times a uint16 is exact in float32, so NumPy and PyTorch agree bit
# for bit). expected.json keeps, per fixture, the SHA-256 of every tile's
# float32 tensor (little-endian, C order) and of its pixel-domain image
# (fdtlib.dct.idct_blocks_np, no rounding), as a cross-check of the layout.
import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np


def texture(h, w, seed):
    r = np.random.default_rng(seed)
    yy, xx = np.mgrid[0:h, 0:w]
    base = 128 + 60 * np.sin(xx / 23.0) * np.cos(yy / 31.0)
    noise = r.normal(0, 9, (h, w))
    return np.clip(base + noise, 0, 255).astype(np.uint8)


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--fdt", type=Path, required=True)
    ap.add_argument("out", type=Path)
    a = ap.parse_args(argv)
    sys.path.insert(0, str(a.fdt))
    import jpeglib
    from PIL import Image

    from fdtlib import dct
    from prep.covers import encode_cover

    a.out.mkdir(parents=True, exist_ok=True)
    # 1. a training cover exactly as prep/covers.py makes them (grayscale, 256 x 256, QF 75)
    encode_cover(texture(256, 256, 1), a.out / "cover-gray-256.jpg", 75, None)
    # 2. a double-compressed cover, 320 x 288 (tiles anchored at the far edges)
    encode_cover(texture(288, 320, 2), a.out / "cover-gray-320x288-double.jpg", 90, 70)
    # 3. a colour photo-like JPEG, 4:2:0, 600 x 400 (luma padded to the MCU), Pillow/libjpeg-turbo
    rgb = np.stack([texture(400, 600, 3), texture(400, 600, 4), texture(400, 600, 5)], -1)
    Image.fromarray(rgb).save(a.out / "colour-420-600x400.jpg", quality=88, subsampling=2)
    # 4. progressive, 4:4:4, 523 x 301 (partial blocks at both edges)
    Image.fromarray(np.ascontiguousarray(rgb[:301, :523])).save(
        a.out / "colour-progressive-523x301.jpg", quality=92, subsampling=0, progressive=True)
    # 5. too small for one tile, 6. flat (no tile passes MIN_NZAC)
    Image.fromarray(texture(200, 300, 6)).save(a.out / "small-300x200.jpg", quality=90)
    Image.fromarray(np.full((300, 300), 128, np.uint8)).save(a.out / "flat-300x300.jpg", quality=90)

    # the tile positions stego-detect must produce: grid and shifted passes (16 blocks),
    # anchored at the far edge; whole blocks only
    def positions(n):
        last = n - 32
        s = set()
        for off in (0, 16):
            p = list(range(off, last + 1, 32))
            if not p or p[-1] != last:
                p.append(last)
            s.update(p)
        return sorted(s)

    expected = {}
    for f in sorted(a.out.glob("*.jpg")):
        j = jpeglib.read_dct(str(f))
        y = j.Y.astype(np.int16)                 # prep/shards.py
        qt = j.qt[0].astype(np.uint16)           # prep/shards.py
        bh, bw = j.height // 8, j.width // 8
        tiles = []
        if bh >= 32 and bw >= 32:
            for by in positions(bh):
                for bx in positions(bw):
                    t = y[by:by + 32, bx:bx + 32]
                    nzac = int(np.count_nonzero(t)) - int(np.count_nonzero(t[..., 0, 0]))
                    if nzac < 256:               # prep/stego.py MIN_NZAC
                        continue
                    coef = t.astype(np.float32) * qt.astype(np.float32)   # GpuTransform
                    pix = dct.idct_blocks_np(t, qt)                       # fdtlib.dct
                    tiles.append({"by": by, "bx": bx, "nzac": nzac,
                                  "coef_sha256": hashlib.sha256(coef.astype("<f4").tobytes()).hexdigest(),
                                  "pixel_sha256": hashlib.sha256(pix.astype("<f4").tobytes()).hexdigest()})
        expected[f.name] = {"width": j.width, "height": j.height, "tiles": tiles,
                            "file_sha256": hashlib.sha256(f.read_bytes()).hexdigest()}
    (a.out / "expected.json").write_text(json.dumps(expected, indent=1) + "\n")
    print(json.dumps({k: len(v["tiles"]) for k, v in expected.items()}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
