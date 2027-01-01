#!/usr/bin/env python3
# Makes the TrustMark-marked test image of tests/watermark/ (no third-party media: the cover is
# drawn here) with Adobe's open TrustMark encoder (MIT code and weights, the ONNX encoder of the
# same release as the decoders in crates/filia-models/models.toml) and TrustMark's own BCH code
# (datalayer.py, bchecc.py from the pinned sdist, as the VM image vendors them). Run it in a
# throw-away container, e.g.
#   docker run --rm -v "$PWD":/w -w /w python:3.12-slim sh -c \
#     'pip install -q onnxruntime numpy pillow && python3 make_trustmark.py OUT_DIR'
# It downloads encoder_Q.onnx, decoder_Q.onnx and the sdist (checked by SHA-256) and writes
#   OUT_DIR/trustmark-q-filia.png   the marked image (256x256), text payload "FILia"
#   OUT_DIR/cover.png               the same image unmarked
# and decodes the marked one again with decoder_Q.onnx (BCH ok, confidence printed).
import hashlib, importlib, os, sys, tarfile, types, urllib.request
import numpy as np
from PIL import Image

BASE = "https://cai-watermark.adobe.net/watermarking/trustmark-models/"
SDIST = ("https://files.pythonhosted.org/packages/53/41/32e84596af94e8696c55060d55eb9eed9d99722a673d12212a1c0c4ef1d2/trustmark-0.9.2.tar.gz",
         "bcaa3bc38ead1c0558df81932672f34e306efaed31389da57dbed100e236b28a")


def fetch(url, path, sha=None):
    if not os.path.exists(path):
        urllib.request.urlretrieve(url, path)
    if sha:
        h = hashlib.sha256(open(path, "rb").read()).hexdigest()
        assert h == sha, f"{path}: sha256 {h}"
    return path


def cover():
    # a drawn photo-like texture: gradients, rings and noise from a fixed seed
    rng = np.random.default_rng(26)
    y, x = np.mgrid[0:256, 0:256].astype(np.float32)
    r = 128 + 80 * np.sin(x / 17.0) * np.cos(y / 23.0)
    g = 128 + 90 * np.sin(np.hypot(x - 100, y - 140) / 9.0)
    b = 60 + 0.6 * x + 0.2 * y
    img = np.stack([r, g, b], -1) + rng.normal(0, 6, (256, 256, 3))
    return Image.fromarray(np.clip(img, 0, 255).astype(np.uint8))


def main(out):
    import onnxruntime as ort
    os.makedirs(out, exist_ok=True)
    work = "/tmp/tm"
    os.makedirs(work, exist_ok=True)
    enc = fetch(BASE + "encoder_Q.onnx", f"{work}/encoder_Q.onnx")
    dec = fetch(BASE + "decoder_Q.onnx", f"{work}/decoder_Q.onnx")
    sd = fetch(SDIST[0], f"{work}/tm.tar.gz", SDIST[1])
    with tarfile.open(sd) as t:
        for m in ("trustmark-0.9.2/trustmark/datalayer.py", "trustmark-0.9.2/trustmark/bchecc.py"):
            f = t.extractfile(m)
            os.makedirs(f"{work}/trustmark", exist_ok=True)
            open(f"{work}/trustmark/{os.path.basename(m)}", "wb").write(f.read())
    pkg = types.ModuleType("trustmark")
    pkg.__path__ = [f"{work}/trustmark"]
    sys.modules["trustmark"] = pkg
    dl = importlib.import_module("trustmark.datalayer").DataLayer(100, verbose=False)
    bits = dl.encode_text(["FILia"])
    secret = np.asarray(bits, dtype=np.float32).reshape(1, 100)
    img = cover()
    img.save(f"{out}/cover.png")
    x = (np.asarray(img, dtype=np.float32) / 255.0).transpose(2, 0, 1)[None] * 2.0 - 1.0
    s = ort.InferenceSession(enc, providers=["CPUExecutionProvider"])
    names = [i.name for i in s.get_inputs()]
    print("encoder inputs:", [(i.name, i.shape) for i in s.get_inputs()])
    feeds = {names[0]: x.astype(np.float32), names[1]: secret}
    stego = s.run(None, feeds)[0]
    y = ((np.clip(stego[0], -1, 1) + 1) / 2 * 255).round().astype(np.uint8).transpose(1, 2, 0)
    Image.fromarray(y).save(f"{out}/trustmark-q-filia.png")
    # decode again as wm-detect does (decoder input 1x3xRxR, logits > 0)
    d = ort.InferenceSession(dec, providers=["CPUExecutionProvider"])
    inp = d.get_inputs()[0]
    res = inp.shape[-1] if isinstance(inp.shape[-1], int) else 245
    im = Image.open(f"{out}/trustmark-q-filia.png").convert("RGB").resize((res, res), Image.BILINEAR)
    z = (np.asarray(im, dtype=np.float32) / 255.0).transpose(2, 0, 1)[None] * 2.0 - 1.0
    logits = d.run(None, {inp.name: z.astype(np.float32)})[0]
    raw = (logits > 0).astype(np.int64)
    text, ok, version = dl.decode_bitstream(raw, MODE="text")[0]
    print("decoded:", repr(text), "bch ok:", ok, "schema:", version, "confidence:", float(np.abs(logits).mean()))
    assert ok and text == "FILia", "the mark did not decode"


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
