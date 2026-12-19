#!/usr/bin/env python3
"""FILia's stand-in for Cuttlefish's oemlock responder (part of the secure_env host daemon), for
the own launcher (own-qemu.sh). U-Boot's Android Verified Boot and the guest's oemlock HAL ask over
a virtio console (hvc10) whether the device is locked. Messages: an 8-byte header
<uint32 command:31 | is_response:1> <uint32 payload_size>, then the payload. Commands
(OemLockField): 0 allowed by carrier, 1 allowed by device, 2 allowed, 3 locked. Answers: locked = 0
(the prepared image needs an unlocked bootloader: its vbmeta has verification disabled), the
"allowed" fields = 1; a set request is acknowledged with the value it set.
Usage: oemlock.py SOCKET LOG   (listens on SOCKET; QEMU connects with server=off)
"""
import os, socket, struct, sys, time

path, log = sys.argv[1], sys.argv[2]
try:
    os.unlink(path)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX); srv.bind(path); srv.listen(1)
state = {0: 1, 1: 1, 2: 1, 3: 0}
# The guest writes the header: a payload is one byte in this protocol. Without a bound the guest
# could make this process collect 4 GiB (review of 19 Dec 2026, S6); anything larger ends the
# connection.
MAX_PAYLOAD = 64


def note(m):
    with open(log, "a") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {m}\n")


def recv_n(c, n):
    b = b""
    while len(b) < n:
        d = c.recv(n - len(b))
        if not d:
            raise EOFError
        b += d
    return b


while True:
    c, _ = srv.accept()
    note("connected")
    try:
        while True:
            w0, size = struct.unpack("<II", recv_n(c, 8))
            cmd = w0 & 0x7FFFFFFF
            if size > MAX_PAYLOAD:
                note(f"cmd {cmd}: payload of {size} bytes refused")
                raise EOFError
            payload = recv_n(c, size) if size else b""
            if payload:                      # a set request
                state[cmd] = payload[0]
            val = state.get(cmd, 0)
            c.sendall(struct.pack("<II", cmd | 0x80000000, 1) + bytes([val]))
            note(f"cmd {cmd} {'set ' + str(payload[0]) if payload else 'get'} -> {val}")
    except (EOFError, OSError):
        note("disconnected")
        c.close()
