#!/usr/bin/env python3
"""FILia: the items of one Android run, for the baseline comparison (android-run.sh).

Runs in the parser jail (vm/jail.sh): every input was written by the guest (the analysis output,
the in-guest items) or by a sink that a sample may have taken over (its logs).
Usage: android-items.py ANALYSIS GUEST_ITEMS SINK_DNS_LOG SINK_TCP_LOG RUN_ID OUT
Items (one per line, sorted, printable ASCII only):
  reader PHASE PROCESS        a process read or mapped the file in that phase (scan, thumbnail,
                              view, helper); short-lived ones as "exited"
  result PHASE CLASS          scan ok|error, thumbnail ok|empty|error, view handled|nohandler|error
  helper MODE ok|error        each parser API the helper ran
  mediaid none                the scan gave no media id
  proc|file|crash|tombstone|avc ...   from the guest (android-items-guest.sh)
  dns NAME                    a name the guest asked the sink (this run only)
  tcp PORT NAME               a TCP connection to the sink's catch-all (this run only), with the
                              name it asked for (TLS SNI, HTTP Host; "-" without one)
  http METHOD HOST PATH       an HTTP request line seen there (digits in the path as N)
"""
import re
import sys

ana, guest, dnslog, tcplog, run, out = sys.argv[1:7]
# the sink slot of the run (android-run.sh SINK_SLOT; default 0)
slot = sys.argv[7] if len(sys.argv) > 7 and sys.argv[7].isdigit() else "0"
items = set()


def clean(s, n=200):
    """printable ASCII only, single spaces, bounded length (the text comes from the guest)"""
    s = "".join(c if 32 <= ord(c) < 127 else "?" for c in s)
    return re.sub(r"\s+", " ", s).strip()[:n]


def lines(path):
    try:
        with open(path, "rb") as f:
            for b in f:
                yield b.decode("latin-1").rstrip("\r\n")
    except FileNotFoundError:
        return


for l in lines(ana):
    m = re.match(r"PHASE (\w+) \| (.*) \| readers: (.*)$", l)
    if m:
        phase, res, readers = m.groups()
        for r in re.findall(r"(\S+)\(\d+\)", readers):
            items.add(f"reader {phase} {clean('exited' if r.startswith('exited:') else r, 80)}")
        if phase == "scan":
            items.add("result scan " + ("ok" if "Result:" in res else "error"))
        elif phase == "thumbnail":
            b = re.search(r"rc=(\d+) bytes=(\d+)", res)
            items.add("result thumbnail " + ("error" if not b or b.group(1) != "0" else "empty" if b.group(2) == "0" else "ok"))
        elif phase == "view":
            items.add("result view " + ("handled" if "Status: ok" in res else "nohandler" if "unable to resolve" in res else "error"))
        elif phase == "helper":
            for mode, st in re.findall(r"FILIA-HELPER mode=(\w[\w-]*) (ok|error)", res):
                items.add(f"helper {mode} {st}")
    elif l.startswith("media id: none"):
        items.add("mediaid none")

for l in lines(guest):
    l = clean(l)
    if l.startswith("proc ["):
        continue    # a kernel thread (kworker, ...): the kernel's own scheduling, never the file
    if re.match(r"(proc|file|crash|tombstone|avc) ", l):
        items.add(l)

def sni(b):
    """the server name of a TLS ClientHello (first bytes of the connection), or None"""
    try:
        if len(b) < 43 or b[0] != 0x16 or b[5] != 0x01:
            return None
        i = 43
        i += 1 + b[i]                                   # session id
        i += 2 + int.from_bytes(b[i:i + 2], "big")      # cipher suites
        i += 1 + b[i]                                   # compression methods
        end = min(len(b), i + 2 + int.from_bytes(b[i:i + 2], "big")); i += 2
        while i + 4 <= end:
            t, n = int.from_bytes(b[i:i + 2], "big"), int.from_bytes(b[i + 2:i + 4], "big")
            if t == 0 and i + 9 <= len(b):              # server_name: list len, type, name len
                ln = int.from_bytes(b[i + 7:i + 9], "big")
                return b[i + 9:i + 9 + ln].decode("latin-1") or None
            i += 4 + n
    except IndexError:
        pass
    return None


tag = re.compile(rf"(^|\s)s{slot} {re.escape(run)} ")   # sink lines carry slot and run
for l in lines(dnslog):
    if tag.search(l):
        m = re.search(r"query\[[A-Z0-9]+\] (\S+)", l)
        if m:
            items.add("dns " + clean(m.group(1).lower(), 120))
for l in lines(tcplog):
    if "FILIA-TCP" not in l or not tag.search(l):
        continue
    m = re.search(r"to=[0-9.]+:(\d+)", l)
    h = re.search(r"first=([0-9a-f]+)", l)
    data = b""
    if h:
        try:
            data = bytes.fromhex(h.group(1)[: len(h.group(1)) // 2 * 2])
        except ValueError:
            pass
    req = data.decode("latin-1")
    name = sni(data)
    rl = re.match(r"(GET|POST|HEAD|PUT|DELETE|OPTIONS|CONNECT) (\S+) HTTP/", req)
    if rl:
        host = re.search(r"\r\nHost: ([^\r\n:]+)", req, re.I)
        name = host.group(1) if host else None
        path = re.sub(r"\d+", "N", rl.group(2).split("?")[0])
        items.add(f"http {rl.group(1)} {clean(name or '-', 100).lower()} {clean(path, 120)}")
    if m:
        # the connection with the name it asked for (TLS SNI or HTTP Host), "-" without one:
        # the same port to another server is another item
        items.add(f"tcp {m.group(1)} {clean(name or '-', 100).lower()}")

with open(out, "w") as f:
    f.write("".join(i + "\n" for i in sorted(items)))
