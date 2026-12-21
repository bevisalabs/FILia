#!/usr/bin/env python3
# Summarises the steganalysis lines of a run (tool "steganalysis",
# stego-detect in the guest): scores, method guess, payload bin and a text
# heatmap, escaped. Runs on the host inside the parser jail (parse_jail in
# vmlib.sh): the program output was written in the VM by a program that read
# the sample, so every field is treated as hostile (known keys only, numbers
# checked, printable ASCII, lengths and sizes capped).
#   stego-report.py OUTPUT.LOG [ITEMS] [JSON_OUT]
# ITEMS gets "steganalysis-error ID" / "steganalysis-unsupported ID" /
# "steganalysis-no-output" lines for the run's behaviour items (a score is
# never an item: the model is experimental and uncalibrated). JSON_OUT gets
# the checked records (one JSON object: {"models": [...], "summary": {...}})
# for stego-batch.sh.
import json
import math
import sys

STATUSES = {"scored", "too-small", "no-tiles", "not-jpeg", "error", "unsupported",
            "no-models", "done"}
SCALE = [(0.1, "."), (0.3, ":"), (0.5, "-"), (0.7, "+"), (0.9, "*"), (2.0, "#")]
MAX_CELLS = 256  # heatmap rows and columns kept (a 32k-px side)


def clean(v, n=120):
    s = "" if v is None else str(v)
    s = "".join(c if 32 <= ord(c) < 127 else "?" for c in s)
    return s if len(s) <= n else s[: n - 1] + "~"


def ident(v):
    s = clean(v, 64)
    return s if s and all(c.isalnum() or c in "._-" for c in s) else "?"


def num(v, lo=-1e9, hi=1e9):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    v = float(v)
    return v if math.isfinite(v) and lo <= v <= hi else None


def word(v):
    s = clean(v, 32)
    return s if s and all(c.isalnum() or c in "-_" for c in s) else None


def check(r):
    """The known keys of one model line, checked; None for anything else."""
    st = r.get("status") if r.get("status") in STATUSES else "?"
    c = {"id": ident(r.get("id")), "status": st, "licence_class": word(r.get("licence_class")),
         "version": clean(r.get("version"), 80), "note": clean(r.get("note"), 300)}
    for k, lo, hi in (("width", 0, 1 << 20), ("height", 0, 1 << 20), ("qf", 1, 100),
                      ("tiles", 0, 1 << 24), ("tiles_skipped", 0, 1 << 24),
                      ("s_spread", -50, 50), ("s_local", -50, 50), ("p_stego_max", 0, 1),
                      ("cpu_s", 0, 1e7), ("wall_s", 0, 1e7), ("ms", 0, 1e10), ("val_auc", 0, 1)):
        c[k] = num(r.get(k), lo, hi)
    c["qf_exact"] = r.get("qf_exact") is True
    c["progressive"] = r.get("progressive") is True
    c["method"] = word(r.get("method"))
    mp = r.get("mean_probs")
    if isinstance(mp, dict):
        c["mean_probs"] = {w: num(p, 0, 1) for k, p in list(mp.items())[:16] if (w := word(k))}
    pl = r.get("payload")
    if isinstance(pl, dict):
        c["payload"] = {"bpnzac": num(pl.get("bpnzac"), 0, 100), "bin": word(pl.get("bin"))}
    lt = r.get("local_tiles")
    if isinstance(lt, list):
        c["local_tiles"] = [{"x": num(t.get("x"), 0, 1 << 20), "y": num(t.get("y"), 0, 1 << 20),
                             "logit": num(t.get("logit"), -50, 50)}
                            for t in lt[:3] if isinstance(t, dict)]
    h = r.get("heat")
    if isinstance(h, dict) and isinstance(h.get("logit"), list):
        grid = []
        for row in h["logit"][:MAX_CELLS]:
            if not isinstance(row, list):
                break
            grid.append([num(v, -50, 50) for v in row[:MAX_CELLS]])
        c["heat"] = {"cell_px": num(h.get("cell_px"), 8, 4096), "logit": grid}
    return c


def p_of(logit):
    return 1 / (1 + math.exp(-logit))


def heat_lines(h):
    rows = []
    for row in h.get("logit", []):
        rows.append("".join(" " if v is None else next(ch for lim, ch in SCALE if p_of(v) < lim)
                            for v in row))
    return rows


def f(v, nd=3):
    return "-" if v is None else f"{v:.{nd}f}"


def main(argv):
    items, models, summary = [], [], None
    n = 0
    with open(argv[1], "rb") as fh:
        for raw in fh:
            if not raw.startswith(b"{"):
                continue
            try:
                r = json.loads(raw[:1 << 20].decode("utf-8", "replace"))
            except ValueError:
                print("  (an unreadable steganalysis line)")
                continue
            if not isinstance(r, dict):
                continue
            n += 1
            if r.get("tool") == "stego-detect":
                st = r.get("status") if r.get("status") in STATUSES else "?"
                summary = {"status": st, "note": clean(r.get("note"), 200),
                           "ms": num(r.get("ms"), 0, 1e10)}
                print(f"  stego-detect {st}: {clean(r.get('scored'), 8)} of {clean(r.get('models'), 8)} "
                      f"model(s) scored, {clean(r.get('ms'), 10)} ms {clean(r.get('note'), 160)}")
                continue
            c = check(r)
            models.append(c)
            print(f"  {c['id']:<24} {c['status']:<11} {f(c['width'], 0)}x{f(c['height'], 0)} "
                  f"QF {f(c['qf'], 0)}{'' if c['qf_exact'] else ' (approx.)'}  [{c['licence_class'] or '?'}]")
            if c["status"] == "scored":
                print(f"      EXPERIMENTAL, UNCALIBRATED (raw scores, no threshold; severity at most low)")
                print(f"      S_spread {f(c['s_spread'])}   S_local {f(c['s_local'])}   "
                      f"max p_stego {f(c['p_stego_max'])}   tiles {f(c['tiles'], 0)} "
                      f"(+{f(c['tiles_skipped'], 0)} skipped, flat)   CPU {f(c['cpu_s'], 1)} s")
                mp = c.get("mean_probs") or {}
                if mp:
                    print("      mean class probabilities: "
                          + ", ".join(f"{k} {f(v)}" for k, v in mp.items()))
                print(f"      method guess: {c['method'] or '-'}"
                      + (f"   payload: {c['payload']['bin'] or '-'} (~{f(c['payload']['bpnzac'], 2)} bpnzAC, rough)"
                         if c.get("payload") else ""))
                for t in c.get("local_tiles", []):
                    print(f"      local tile at x={f(t['x'], 0)} y={f(t['y'], 0)} px: logit {f(t['logit'])}")
                if c.get("heat"):
                    print(f"      heatmap, one character per {f(c['heat']['cell_px'], 0)} px "
                          "(p_stego: . <0.1  : <0.3  - <0.5  + <0.7  * <0.9  # >=0.9; blank: flat, not scored)")
                    for line in heat_lines(c["heat"])[:80]:
                        print(f"        |{line[:160]}|")
                print("      reading: statistical traces typical of steganography, if high; "
                      "never proof of a hidden message")
            elif c["note"]:
                print(f"      {c['note']}")
            if c["status"] in ("error", "unsupported"):
                items.append(f"steganalysis-{c['status']} {c['id']}")
            if c["licence_class"] in ("non-commercial", "unlicensed"):
                print(f"      ({c['licence_class']}: for your own investigation only, never in a paid or hosted service)")
    if n == 0:
        print("  no steganalysis output (see the program output above)")
        items.append("steganalysis-no-output")
    if len(argv) > 2:
        with open(argv[2], "w") as fh:
            fh.write("".join(x + "\n" for x in items))
    if len(argv) > 3:
        with open(argv[3], "w") as fh:
            json.dump({"models": models, "summary": summary}, fh)


if __name__ == "__main__":
    main(sys.argv)
