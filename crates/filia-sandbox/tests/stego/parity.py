#!/usr/bin/env python3
# Parity of the steganalysis tool's model input with the training code
# (tests/stego_scripts.rs runs it with FILIA_STEGO_PYTHON, a Python with numpy
# and jpeglib, e.g. the image's /opt/filia/wm/bin/python).
#   parity.py STEGO_DETECT FIXTURES_DIR
# For every fixture: stego-detect --dump-tiles must give exactly the tiles and
# the float32 tensors of expected.json, which make_fixtures.py computed with
# filia-detect-train's own code (prep/shards.py + train/m6_jpeg_stego.py), and
# their pixel-domain image (the inverse DCT without rounding) must match
# fdtlib.dct.idct_blocks_np.
import hashlib
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np


def dct_matrix():
    d = np.zeros((8, 8), dtype=np.float64)
    for k in range(8):
        c = math.sqrt(1 / 8) if k == 0 else math.sqrt(2 / 8)
        for n in range(8):
            d[k, n] = c * math.cos((2 * n + 1) * k * math.pi / 16)
    return d


def main(argv):
    tool, fx = argv[1], Path(argv[2])
    exp = json.loads((fx / "expected.json").read_text())
    d = dct_matrix()
    bad = 0
    with tempfile.TemporaryDirectory() as t:
        for name, e in exp.items():
            f = fx / name
            if hashlib.sha256(f.read_bytes()).hexdigest() != e["file_sha256"]:
                print(f"{name}: fixture changed"); bad += 1; continue
            npz = Path(t) / (name + ".npz")
            p = subprocess.run([sys.executable, "-I", tool, str(f), f"--dump-tiles={npz}"],
                               capture_output=True, text=True)
            if p.returncode != 0:
                print(f"{name}: stego-detect failed: {p.stderr[-400:]}"); bad += 1; continue
            z = np.load(npz)
            pos = [list(map(int, r)) for r in z["pos"]]
            want = [[x["by"], x["bx"]] for x in e["tiles"]]
            if pos != want:
                print(f"{name}: tiles {pos} != {want}"); bad += 1; continue
            for i, x in enumerate(e["tiles"]):
                coef = z["coef"][i]
                if coef.dtype != np.float32 or coef.shape != (32, 32, 8, 8):
                    print(f"{name}: tile {i} {coef.dtype} {coef.shape}"); bad += 1; break
                if hashlib.sha256(coef.astype("<f4").tobytes()).hexdigest() != x["coef_sha256"]:
                    print(f"{name}: tile {i} at {want[i]}: tensor differs from training"); bad += 1; break
                # the inverse DCT the ONNX graph does (export/onnx_export.py), unscaled, in float64
                # as fdtlib.dct.idct_blocks_np: coef here is already dequantised
                blocks = d.T @ coef.astype(np.float64) @ d
                pix = blocks.transpose(0, 2, 1, 3).reshape(256, 256).astype(np.float32)
                if hashlib.sha256(pix.astype("<f4").tobytes()).hexdigest() != x["pixel_sha256"]:
                    print(f"{name}: tile {i}: pixel-domain image differs"); bad += 1; break
            print(f"{name}: {len(pos)} tile(s) {'ok' if not bad else ''}")
    print("parity ok" if not bad else f"parity FAILED ({bad})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
