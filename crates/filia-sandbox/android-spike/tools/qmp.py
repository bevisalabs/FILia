#!/usr/bin/env python3
"""Minimal QMP client for the own launcher (own-qemu.sh): run commands, wait for migration.
Usage: qmp.py SOCKET CMD...
  CMD is a JSON command ('{"execute": "stop"}') or one of:
    wait-migration   poll query-migrate until completed (exit 1 on failed/cancelled)
Prints each command's "return" as one JSON line; exits 1 on a QMP error.
"""
import json
import socket
import sys
import time

MAX_LINE = 8 << 20
sock = socket.socket(socket.AF_UNIX)
sock.connect(sys.argv[1])
f = sock.makefile("rwb", buffering=0)


def read():
    while True:
        # QEMU's answers are bounded here: a taken-over QEMU must not make this unjailed client
        # collect an endless line (review of 19 Dec 2026, S6)
        line = f.readline(MAX_LINE)
        if not line:
            sys.exit("QMP connection closed")
        if not line.endswith(b"\n"):
            sys.exit("QMP answer over the line limit: refused")
        msg = json.loads(line)
        if "event" in msg:              # events are not answers
            continue
        return msg


def call(cmd):
    f.write((json.dumps(cmd) + "\n").encode())
    r = read()
    if "error" in r:
        sys.exit(f"QMP error: {r['error']}")
    return r.get("return")


read()                                  # greeting
call({"execute": "qmp_capabilities"})
for a in sys.argv[2:]:
    if a == "wait-migration":
        t = time.time()
        while True:
            r = call({"execute": "query-migrate"})
            st = r.get("status")
            if st == "completed":
                print(json.dumps({"migration": "completed", "seconds": round(time.time() - t, 1)}))
                break
            if st in ("failed", "cancelled"):
                sys.exit(f"migration {st}: {r.get('error-desc', '')}")
            time.sleep(0.2)
    else:
        print(json.dumps(call(json.loads(a))))
