#!/usr/bin/env python3
"""Console relay for the own launcher: QEMU connects the guest's console (hvc1, the userdebug
shell started by init because of androidboot.console=hvc1) to GUEST_SOCK at start, so the shell
never sees end-of-file; command clients connect to CTL_SOCK one at a time and get the console's
output while connected. Everything the console prints is also appended to LOG.
Usage: conrelay.py GUEST_SOCK CTL_SOCK LOG
"""
import os, select, socket, sys

gpath, cpath, log = sys.argv[1:4]
for p in (gpath, cpath):
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass
gs = socket.socket(socket.AF_UNIX); gs.bind(gpath); gs.listen(1)
cs = socket.socket(socket.AF_UNIX); cs.bind(cpath); cs.listen(4)
guest = client = None
lf = open(log, "ab", buffering=0)
while True:
    rd = [s for s in (gs, cs, guest, client) if s is not None]
    for s in select.select(rd, [], [])[0]:
        if s is gs:
            guest = gs.accept()[0]
        elif s is cs:
            if client is not None:
                client.close()
            client = cs.accept()[0]
        elif s is guest:
            d = guest.recv(65536)
            if not d:
                guest.close(); guest = None; continue
            lf.write(d)
            if client is not None:
                try:
                    client.sendall(d)
                except OSError:
                    client.close(); client = None
        elif s is client:
            try:   # a client that goes away (killed, timed out) must never take the relay down
                d = client.recv(65536)
            except OSError:
                d = b""
            if not d:
                client.close(); client = None; continue
            if guest is not None:
                guest.sendall(d)
