#!/usr/bin/env python3
# Summarises the watermark detectors' lines of a run (tool "watermark",
# wm-detect in the guest): one line per detector, escaped. Runs on the host
# inside the parser jail (parse_jail in vmlib.sh): the program output was
# written in the VM by a program that read the sample, so every field is
# treated as hostile (only known keys, printable ASCII, lengths capped).
#   wm-report.py OUTPUT.LOG [ITEMS] [JSON_OUT]
# ITEMS gets one "watermark-detected ID" line per detection (and
# "watermark-error ID"), for the run's behaviour items. JSON_OUT gets the
# checked records ({"detectors": [...]}: id, tool, category, status, score,
# rating, bits, payload, licence_class), which `filia scan` turns into
# findings (FM-115) and keeps in the result.
import json
import sys

STATUSES = {"detected", "not-detected", "bits-only", "error", "unsupported", "no-detectors", "done"}


def clean(v, n=120):
    s = "" if v is None else str(v)
    s = "".join(c if 32 <= ord(c) < 127 else "?" for c in s)
    return s if len(s) <= n else s[: n - 1] + "~"


def ident(v):
    s = clean(v, 64)
    return s if s and all(c.isalnum() or c in "._-" for c in s) else "?"


def main(argv):
    items, records = [], []
    n = 0
    with open(argv[1], "rb") as f:
        for raw in f:
            if not raw.startswith(b"{"):
                continue
            try:
                r = json.loads(raw[:65536].decode("utf-8", "replace"))
            except ValueError:
                print("  (an unreadable detector line)")
                continue
            if not isinstance(r, dict):
                continue
            st = r.get("status")
            st = st if st in STATUSES else "?"
            n += 1
            if r.get("tool") == "wm-detect":
                print(f"  wm-detect {st}: {clean(r.get('detectors'), 8)} detector(s), "
                      f"{clean(r.get('detected'), 8)} detected, {clean(r.get('coverage'), 80)}, "
                      f"{clean(r.get('ms'), 10)} ms {clean(r.get('note'), 160)}")
                continue
            i = ident(r.get("id"))
            cls = clean(r.get("licence_class"), 16)
            line = f"  {i:<28} {st:<13} score={clean(r.get('score'), 12):<8} {clean(r.get('ms'), 10):>6} ms  [{cls}]"
            print(line)
            bits = clean(r.get("bits"), 1100)
            rec = {"id": i, "tool": ident(r.get("tool")), "category": ident(r.get("category")),
                   "status": st, "score": clean(r.get("score"), 12), "rating": clean(r.get("rating"), 160),
                   "bits": bits if all(c in "01" for c in bits) else "", "licence_class": cls,
                   "note": clean(r.get("note"), 200), "payload": {}}
            if isinstance(r.get("payload"), dict):
                rec["payload"] = {clean(k, 24): clean(v, 200) for k, v in list(r["payload"].items())[:4]}
            if len(records) < 64:
                records.append(rec)
            if st == "detected":
                print(f"      rating: {clean(r.get('rating'), 160)}")
                if bits:
                    print(f"      payload bits ({len(bits)}): {bits}")
                payload = r.get("payload")
                if isinstance(payload, dict):
                    for k, v in list(payload.items())[:4]:
                        print(f"      {clean(k, 24)}: {clean(v, 200)}")
                items.append(f"watermark-detected {i}")
            elif st == "bits-only" and bits:
                print(f"      bits ({len(bits)}, no presence test): {bits}")
            if st in ("error", "unsupported"):
                print(f"      {clean(r.get('note'), 200)}")
                items.append(f"watermark-{st} {i}")
            if cls in ("non-commercial", "unlicensed"):
                print(f"      ({cls}: for your own investigation only, never in a paid or hosted service)")
    if n == 0:
        print("  no detector output (see the program output above)")
        items.append("watermark-no-output")
    if len(argv) > 2:
        with open(argv[2], "w") as f:
            f.write("".join(x + "\n" for x in items))
    if len(argv) > 3:
        with open(argv[3], "w") as f:
            json.dump({"detectors": records}, f)


if __name__ == "__main__":
    main(sys.argv)
