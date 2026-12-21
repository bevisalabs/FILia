#!/usr/bin/env python3
# The summary of a stego-batch.sh run: summary.csv, summary.json and
# report.html in OUTDIR, one row per file, highest S_local first. Reads only
# what stego-report.py already checked (json/N.json) and what the batch wrote
# itself (json/N.path, N.size, N.skip). Paths are the user's own file names,
# but may be odd: escaped in the HTML, quoted in the CSV, never interpreted.
# EXPERIMENTAL, UNCALIBRATED model: raw scores, no threshold.
#   stego-summary.py OUTDIR
import csv
import html
import json
import math
import os
import sys
import urllib.parse

COLS = ["rank", "path", "bytes", "status", "width", "height", "qf", "qf_exact", "tiles",
        "tiles_skipped", "s_spread", "s_local", "p_stego_max", "method", "payload_bin",
        "payload_bpnzac", "cpu_s", "wall_s", "model", "note"]
HEAT_FILES = 300  # files with a heatmap in report.html (the highest S_local first)


def visible(s):
    """Control characters (a newline in a file name) shown, never acted on."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in s)


def read(p, default=""):
    try:
        with open(p, "rb") as f:
            return f.read(1 << 16).decode("utf-8", "surrogateescape")
    except FileNotFoundError:
        return default


def rows_of(out):
    jd = os.path.join(out, "json")
    ns = sorted({int(n.split(".")[0]) for n in os.listdir(jd) if n.split(".")[0].isdigit()})
    rows = []
    for n in ns:
        base = os.path.join(jd, str(n))
        path = read(base + ".path")
        size = read(base + ".size", "0").strip()
        skip = read(base + ".skip").strip()
        row = {"path": path, "bytes": int(size) if size.isdigit() else None, "n": n}
        if skip:
            row.update(status=skip.split(":")[0] if skip == "not-jpeg" else "failed", note=skip)
            rows.append(row)
            continue
        try:
            with open(base + ".json") as f:
                rec = json.load(f)
        except (FileNotFoundError, ValueError):
            row.update(status="no-output", note="no steganalysis output (see runs/)")
            rows.append(row)
            continue
        models = rec.get("models") or []
        if not models:
            s = (rec.get("summary") or {})
            row.update(status=s.get("status") or "no-output", note=s.get("note"))
            rows.append(row)
            continue
        for m in models:  # one row per installed model (usually one)
            r = dict(row)
            pl = m.get("payload") or {}
            r.update({k: m.get(k) for k in ("status", "width", "height", "qf", "qf_exact", "tiles",
                                             "tiles_skipped", "s_spread", "s_local", "p_stego_max",
                                             "method", "cpu_s", "wall_s", "note")})
            r.update(model=m.get("id"), payload_bin=pl.get("bin"), payload_bpnzac=pl.get("bpnzac"),
                     heat=m.get("heat"), local_tiles=m.get("local_tiles"),
                     mean_probs=m.get("mean_probs"))
            for k in ("width", "height", "qf", "tiles", "tiles_skipped"):
                if isinstance(r.get(k), float):
                    r[k] = int(r[k])
            rows.append(r)
    rows.sort(key=lambda r: (r.get("s_local") is None, -(r.get("s_local") or 0.0), r["n"]))
    for i, r in enumerate(rows, 1):
        r["rank"] = i
    return rows


def color(logit):
    p = 1 / (1 + math.exp(-logit))
    # transparent blue (low) .. red (high)
    return f"rgba({int(255 * p)},{int(60 + 40 * (1 - p))},{int(255 * (1 - p))},{0.15 + 0.5 * p:.2f})"


def heat_html(r):
    h = r.get("heat") or {}
    grid, cell, w, ht = h.get("logit"), h.get("cell_px"), r.get("width"), r.get("height")
    if not grid or not cell or not w or not ht:
        return ""
    cells = []
    for y, row in enumerate(grid):
        for x, v in enumerate(row):
            if v is None:
                continue
            cells.append(
                f'<div class="c" style="left:{100 * x * cell / w:.3f}%;top:{100 * y * cell / ht:.3f}%;'
                f'width:{100 * cell / w:.3f}%;height:{100 * cell / ht:.3f}%;background:{color(v)}" '
                f'title="logit {v:.2f}"></div>')
    src = "file://" + urllib.parse.quote(os.path.abspath(r["path"]), safe="/")
    return (f'<div class="hm" style="aspect-ratio:{w}/{ht}"><img src="{html.escape(src)}" alt="" '
            f'loading="lazy">{"".join(cells)}</div>')


def f(v, nd=3):
    return "" if v is None else (f"{v:.{nd}f}" if isinstance(v, float) else str(v))


def main(argv):
    out = argv[1]
    rows = rows_of(out)
    with open(os.path.join(out, "summary.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(COLS)
        for r in rows:
            w.writerow([visible(r["path"]) if k == "path" else f(r.get(k), 4) for k in COLS])
    with open(os.path.join(out, "summary.json"), "w") as fh:
        json.dump({"experimental": True, "calibrated": False,
                   "reading": "raw scores of an uncalibrated model; a high score means statistical "
                              "traces typical of steganography, never proof of a hidden message",
                   "files": [{**{k: r.get(k) for k in COLS}, "path": visible(r["path"]),
                              "mean_probs": r.get("mean_probs"), "local_tiles": r.get("local_tiles"),
                              "heat": r.get("heat")} for r in rows]}, fh, indent=1)
    trs, figs = [], []
    for r in rows:
        trs.append("<tr>" + "".join(
            f"<td>{html.escape(visible(r['path']) if k == 'path' else f(r.get(k), 3))}</td>" for k in COLS[:-1])
            + "</tr>")
        if r.get("heat") and len(figs) < HEAT_FILES:
            figs.append(f"<figure><figcaption>#{r['rank']} {html.escape(visible(r['path']))}: "
                        f"S_local {f(r.get('s_local'))}, S_spread {f(r.get('s_spread'))}, "
                        f"method {html.escape(f(r.get('method')))}</figcaption>{heat_html(r)}</figure>")
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src file:; style-src 'unsafe-inline'">
<title>FILia M6 steganalysis: {len(rows)} file(s)</title>
<style>
body{{font:13px system-ui,sans-serif;margin:1.5em;color:#222}} table{{border-collapse:collapse}}
td,th{{border:1px solid #ccc;padding:2px 6px;text-align:right}} td:nth-child(2){{text-align:left;max-width:40em;overflow-wrap:anywhere}}
.warn{{background:#fff4d6;border:1px solid #e0b000;padding:.6em 1em;max-width:60em}}
figure{{display:inline-block;width:360px;margin:8px;vertical-align:top}} figcaption{{font-size:12px;overflow-wrap:anywhere}}
.hm{{position:relative;width:100%;overflow:hidden;background:#eee}} .hm img{{position:absolute;width:100%;height:100%}}
.c{{position:absolute;box-sizing:border-box;border:1px solid rgba(255,255,255,.25)}}
</style></head><body>
<h1>FILia M6 steganalysis</h1>
<p class="warn"><b>Experimental, uncalibrated model.</b> Raw scores (logits of p_stego), no threshold:
a high score means <i>statistical traces typical of steganography</i> (trained on simulated J-UNIWARD,
UERD and nsF5 only), never that a hidden message was found. Recompressed photos (platforms, editors)
raise false alarms. S_local: mean of the 3 best tiles that share no block; S_spread: mean over all
tiles. Heatmaps: one cell per 128 px, blue low, red high; no cell where the content is flat.</p>
<table><tr>{"".join(f"<th>{c}</th>" for c in COLS[:-1])}</tr>
{"".join(trs)}</table>
<h2>Heatmaps (highest S_local first)</h2>
{"".join(figs)}
</body></html>
"""
    with open(os.path.join(out, "report.html"), "w") as fh:
        fh.write(page)
    scored = [r for r in rows if r.get("status") == "scored"]
    print(f"{len(rows)} row(s), {len(scored)} scored; highest S_local first:")
    for r in rows[:15]:
        print(f"  {r['rank']:>4}  S_local {f(r.get('s_local')):>7}  S_spread {f(r.get('s_spread')):>7}  "
              f"{f(r.get('method')):<9} {f(r.get('status')):<10} {visible(r['path'])[:100]}")
    print(f"written: {out}/summary.csv, summary.json, report.html")


if __name__ == "__main__":
    main(sys.argv)
