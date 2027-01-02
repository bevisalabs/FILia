#!/usr/bin/env python3
# Summarises the audio analysis of a run (tool "audio", filia-audio-analyze in
# the guest: LSB statistics, DeepSound header and file table, near-ultrasonic
# beacons and FSK, infrasound, echo hiding). Runs on the host inside the parser
# jail (parse_jail in vmlib.sh): the program read the sample in the VM, so its
# output is hostile (only known keys, numbers range-checked, strings escaped
# and capped, lists capped).
#   audio-report.py OUTPUT.LOG [ITEMS] [JSON_OUT]
# The output is one JSON line per analysed file or audio stream (audio-one: for a
# video, a line {"tool": "audio-streams", "streams": N} first, then one line per
# stream with its "stream" description, or an "extract-failed" line).
# ITEMS gets "audio-error" or "audio-no-output" when nothing usable came back,
# "audio-extract-error N" when ffmpeg could not take streams out; JSON_OUT the
# checked report ({"stream_count", "streams", "failed", "errors"}; each stream names its
# spectrogram's number, "spectrogram"), which
# `filia scan` turns into findings (FM-117, FM-118) and keeps in the result.
import json
import math
import re
import sys


def clean(v, n=120):
    s = "" if v is None else str(v)
    s = "".join(c if 32 <= ord(c) < 127 else "?" for c in s)
    return s if len(s) <= n else s[: n - 1] + "~"


def num(v, lo, hi):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    v = float(v)
    return v if math.isfinite(v) and lo <= v <= hi else None


def flag(v):
    return v is True


def check(r):
    out = {
        "codec": clean(r.get("codec"), 32),
        "rate": num(r.get("rate"), 0, 10_000_000),
        "channels": num(r.get("channels"), 0, 4096),
        "seconds": num(r.get("seconds"), 0, 1e9),
        "cut": flag(r.get("cut")),
        "decode_errors": num(r.get("decode_errors"), 0, 1e15),
        "bits": num(r.get("bits"), 0, 64),
        "lsb": [],
        "deepsound": None,
        "beacons": None,
        "echo": None,
    }
    for ch in (r.get("lsb") or [])[:8] if isinstance(r.get("lsb"), list) else []:
        if isinstance(ch, dict):
            out["lsb"].append({
                "samples": num(ch.get("samples"), 0, 1e15),
                "chi_p": num(ch.get("chi_p"), 0, 1),
                "chi_p_head": num(ch.get("chi_p_head"), 0, 1),
                "rs_rate": num(ch.get("rs_rate"), -10, 10),
                "mean_step": num(ch.get("mean_step"), 0, 1e12),
                "informative": flag(ch.get("informative")),
            })
    ds = r.get("deepsound")
    if isinstance(ds, dict):
        files = ds.get("files") if isinstance(ds.get("files"), list) else []
        out["deepsound"] = {
            "offset": num(ds.get("offset"), 0, 1e15),
            "mode": clean(ds.get("mode"), 24),
            "encrypted": flag(ds.get("encrypted")),
            "layout": clean(ds.get("layout"), 32),
            "damaged": flag(ds.get("damaged")),
            "files": [{"name": clean(f.get("name"), 120), "size": num(f.get("size"), 0, 1e15)}
                      for f in files[:32] if isinstance(f, dict)],
            "file_count": len(files),
        }
    b = r.get("beacons")
    if isinstance(b, dict):
        carriers = b.get("carriers") if isinstance(b.get("carriers"), list) else []
        tones = b.get("fsk_tones") if isinstance(b.get("fsk_tones"), list) else []
        out["beacons"] = {
            "possible": flag(b.get("possible")),
            "reason": clean(b.get("reason"), 160),
            "bandwidth_hz": num(b.get("bandwidth_hz"), 0, 1e7),
            "carriers": [{"hz": num(c.get("hz"), 0, 1e7), "start_s": num(c.get("start_s"), 0, 1e9),
                          "duration_s": num(c.get("duration_s"), 0, 1e9), "peak_db": num(c.get("peak_db"), -1e4, 1e4)}
                         for c in carriers[:32] if isinstance(c, dict)],
            "fsk_tones": [t for t in (num(x, 0, 1e7) for x in tones[:16]) if t is not None],
            "fsk_changes": num(b.get("fsk_changes"), 0, 1e12),
            "fsk": flag(b.get("fsk")),
            "infrasonic_share": num(b.get("infrasonic_share"), 0, 1),
            "infrasonic": flag(b.get("infrasonic")),
        }
    e = r.get("echo")
    if isinstance(e, dict):
        out["echo"] = {"peak_ms": num(e.get("peak_ms"), 0, 1e6), "z": num(e.get("z"), -1e6, 1e6),
                       "echo_like": flag(e.get("echo_like"))}
    # which spectrogram-N.lvl the analyser wrote for this file or stream (the host labels the
    # picture with the stream and its sample rate); only the number, 0-15
    lv = r.get("levels")
    m = re.fullmatch(r"spectrogram-([0-9]{1,2})\.lvl", lv) if isinstance(lv, str) else None
    out["spectrogram"] = int(m.group(1)) if m and int(m.group(1)) < 16 else None
    return out


STREAM_KEYS = ("index", "codec", "channels", "sample_rate", "duration", "bits", "language", "handler")


def stream_of(v):
    if not isinstance(v, dict):
        return None
    return {k: clean(v.get(k), 120) for k in STREAM_KEYS if v.get(k) is not None}


def label(st):
    if not st:
        return ""
    lang = f", {st['language']}" if st.get("language") else ""
    hand = f", {st['handler']}" if st.get("handler") else ""
    return f"audio stream {st.get('index', '?')} ({st.get('codec', '?')}{lang}{hand}, {st.get('duration', '?')} s): "


def main(argv):
    items = []
    out = {"stream_count": None, "streams": [], "failed": [], "errors": []}
    seen = False
    with open(argv[1], "rb") as fh:
        for raw in fh.read(8 << 20).splitlines():
            if not raw.startswith(b"{"):
                continue
            try:
                r = json.loads(raw[:4 << 20].decode("utf-8", "replace"))
            except ValueError:
                print("  (an unreadable audio analysis line)")
                continue
            if not isinstance(r, dict):
                continue
            seen = True
            if r.get("tool") == "audio-streams":
                if "streams" in r:
                    out["stream_count"] = num(r.get("streams"), 0, 1e6)
                    print(f"  audio streams in the video: {out['stream_count']}")
                elif r.get("status") == "extract-failed" and len(out["failed"]) < 16:
                    f = {"stream": num(r.get("stream"), 0, 1e6), "rc": num(r.get("rc"), -1e6, 1e6)}
                    out["failed"].append(f)
                    print(f"  audio stream {f['stream']}: ffmpeg could not take it out (exit {f['rc']})")
                continue
            st = stream_of(r.get("stream"))
            if "error" in r and "codec" not in r:
                if len(out["errors"]) < 16:
                    out["errors"].append({"stream": st, "error": clean(r.get("error"), 200)})
                print(f"  {label(st)}the samples did not decode: {clean(r.get('error'), 200)}")
                continue
            if len(out["streams"]) >= 16:
                continue
            report = check(r)
            report["stream"] = st
            report["lsb_skipped"] = clean(r.get("lsb_skipped"), 80) if r.get("lsb_skipped") else ""
            out["streams"].append(report)
            print(f"  {label(st)}{report['codec'] or '?'}, {report['rate']} Hz, {report['channels']} channel(s), "
                  f"{report['seconds']} s{' (cut)' if report['cut'] else ''}")
            for k, ch in enumerate(report["lsb"]):
                print(f"    LSB channel {k}: chi_p {ch['chi_p']} (head {ch['chi_p_head']}), RS {ch['rs_rate']}"
                      f"{'' if ch['informative'] else ' (not informative: loud material)'}")
            if report["lsb_skipped"]:
                print(f"    LSB: {report['lsb_skipped']}")
            if report["deepsound"]:
                d = report["deepsound"]
                print(f"    DeepSound-format payload: {'encrypted' if d['encrypted'] else 'plain'}, "
                      f"{d['file_count']} file(s){', damaged' if d['damaged'] else ''}")
            b = report["beacons"]
            if b:
                print(f"    beacons: possible {b['possible']} ({b['reason']}), {len(b['carriers'])} carrier(s), "
                      f"FSK {b['fsk']}, infrasonic {b['infrasonic']}")
            if report["echo"]:
                print(f"    echo: peak {report['echo']['peak_ms']} ms, z {report['echo']['z']}")
    if not seen:
        print("  no audio analysis output (see the program output above)")
        items.append("audio-no-output")
    elif out["stream_count"] == 0:
        print("  no audio stream in the video")
    elif out["errors"] and not out["streams"]:
        items.append("audio-error")
    if out["failed"]:
        items.append(f"audio-extract-error {len(out['failed'])}")
    if len(argv) > 2:
        with open(argv[2], "w") as fh:
            fh.write("".join(x + "\n" for x in items))
    if len(argv) > 3:
        with open(argv[3], "w") as fh:
            json.dump(out, fh)


if __name__ == "__main__":
    main(sys.argv)
