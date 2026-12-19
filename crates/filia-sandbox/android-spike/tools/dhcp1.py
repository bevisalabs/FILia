#!/usr/bin/env python3
"""FILia Android spike A.2.9: a DHCP-only responder on one QEMU hub port.

FILia's sink has no DHCP (plan section 1), but Android's Ethernet asks for a lease.
This answers DHCP and nothing else, with exactly one lease: the sink's sample address
10.0.2.15/24, router and DNS 10.0.2.1 (the sink). Every other frame on the hub (ARP,
DNS, TCP, ...) is ignored here and answered by the sink on its own hub port.

QEMU side:  -netdev dgram,id=D,local.type=unix,local.path=QSOCK,remote.type=unix,remote.path=MYSOCK
            -netdev hubport,id=hpD,hubid=N,netdev=D
Usage:      dhcp1.py MYSOCK QSOCK LOG
Prototype of plan 0.3 item 6 ("optional DHCP per slot, exactly one lease").
"""
import os
import socket
import struct
import sys
import time

MY, QEMU, LOG = sys.argv[1], sys.argv[2], sys.argv[3]
SERVER_MAC = bytes.fromhex("525400000d01")
SERVER_IP = socket.inet_aton("10.0.2.1")
LEASE_IP = socket.inet_aton("10.0.2.15")
MASK = socket.inet_aton("255.255.255.0")
LEASE_S = 86400


def log(msg):
    with open(LOG, "a") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {msg}\n")


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def options(raw):
    out, i = {}, 0
    while i < len(raw):
        code = raw[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(raw):
            break
        n = raw[i + 1]
        out[code] = raw[i + 2:i + 2 + n]
        i += 2 + n
    return out


def reply(xid, flags, chaddr, mtype):
    opts = bytes([53, 1, mtype]) + bytes([54, 4]) + SERVER_IP + bytes([51, 4]) + struct.pack("!I", LEASE_S)
    opts += bytes([1, 4]) + MASK + bytes([3, 4]) + SERVER_IP + bytes([6, 4]) + SERVER_IP + b"\xff"
    bootp = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 2, 1, 6, 0, xid, 0, flags, b"\0" * 4, LEASE_IP,
                        SERVER_IP, b"\0" * 4, chaddr.ljust(16, b"\0"), b"", b"") + b"\x63\x82\x53\x63" + opts
    udp = struct.pack("!HHHH", 67, 68, 8 + len(bootp), 0) + bootp  # UDP checksum 0: allowed for IPv4
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, SERVER_IP, b"\xff" * 4)
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return b"\xff" * 6 + SERVER_MAC + b"\x08\x00" + ip + udp


def main():
    try:
        os.unlink(MY)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.bind(MY)
    log(f"dhcp1 listening on {MY}, lease 10.0.2.15/24 router/dns 10.0.2.1")
    while True:
        try:
            fr = s.recv(65536)
            out = answer(fr)
        except (IndexError, struct.error) as e:   # a malformed frame must not end the responder
            log(f"malformed frame ignored: {type(e).__name__}")
            continue
        if out is None:
            continue
        try:
            s.sendto(out, QEMU)
        except OSError as e:
            log(f"send failed: {e}")


def answer(fr):
    """The reply frame for a DHCP DISCOVER or REQUEST, else None. The frame is the guest's."""
    # Ethernet IPv4, UDP, 68 -> 67, BOOTREQUEST with the DHCP cookie
    if len(fr) < 14 + 20 + 8 + 240 or fr[12:14] != b"\x08\x00":
        return None
    ihl = (fr[14] & 0x0F) * 4
    if fr[14 + 9] != 17:
        return None
    u = 14 + ihl
    sport, dport = struct.unpack("!HH", fr[u:u + 4])
    if (sport, dport) != (68, 67):
        return None
    b = fr[u + 8:]
    if len(b) < 240 or b[0] != 1 or b[236:240] != b"\x63\x82\x53\x63":
        return None
    xid, flags = struct.unpack("!I", b[4:8])[0], struct.unpack("!H", b[10:12])[0]
    chaddr = b[28:34]
    o = options(b[240:])
    mt = (o.get(53) or b"\0")[0]
    mac = chaddr.hex(":")
    if mt == 1:
        log(f"DISCOVER from {mac} -> OFFER 10.0.2.15")
        return reply(xid, flags, chaddr, 2)
    if mt == 3:
        log(f"REQUEST from {mac} -> ACK 10.0.2.15")
        return reply(xid, flags, chaddr, 5)
    log(f"DHCP type {mt} from {mac}: ignored")
    return None


if __name__ == "__main__":
    main()
