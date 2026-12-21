#!/bin/sh
# Proves on this host that the jail's seccomp filter (seccomp-deny.py) denies
# what it says and still lets a jailed program work (review of 19 Dec 2026).
#   jail-selftest.sh            exit 0: every check passed
# It runs a small Python program in the parser jail (jail.sh, the same
# bubblewrap call and filter as QEMU's and the helpers') that makes each call
# and compares the error. No VM, no image, about half a second.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/jail.sh"
parse_jail -- /usr/bin/python3 -I -c '
import ctypes, errno, os, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
def sc(nr, *a):
    ctypes.set_errno(0)
    return 0 if libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(x) for x in a]) != -1 else ctypes.get_errno()
E = errno
checks = [  # name, call number, arguments, expected errno
    ("io_uring_setup", 425, (0, 0), E.ENOSYS), ("clone3", 435, (0, 0), E.ENOSYS),
    ("io_setup (Linux AIO)", 206, (1, 0), E.ENOSYS),
    ("a call newer than the list (463)", 463, (), E.ENOSYS), ("call 1000", 1000, (), E.ENOSYS),
    ("unshare(CLONE_NEWUSER)", 272, (0x10000000,), E.EPERM), ("clone(CLONE_NEWNET)", 56, (0x40000000, 0), E.EPERM),
    ("mount", 165, (0, 0, 0, 0, 0), E.EPERM), ("bpf", 321, (0, 0, 0), E.EPERM),
    ("perf_event_open", 298, (0, 0, 0, 0, 0), E.EPERM), ("userfaultfd", 323, (0,), E.EPERM),
    ("ptrace", 101, (0, 0, 0, 0), E.EPERM), ("process_vm_readv", 310, (1, 0, 0, 0, 0, 0), E.EPERM),
    ("keyctl", 250, (0, 0), E.EPERM), ("execveat", 322, (-1, 0, 0, 0, 0), E.EPERM),
    ("pidfd_getfd", 438, (0, 0, 0), E.EPERM), ("kcmp", 312, (1, 1, 0, 0, 0), E.EPERM),
    ("modify_ldt", 154, (0, 0, 0), E.EPERM), ("vmsplice", 278, (0, 0, 0, 0), E.EPERM),
    ("personality", 135, (0xFFFFFFFF,), E.EPERM), ("shmget", 29, (0, 4096, 0), E.EPERM),
    ("mq_open", 240, (0, 0), E.EPERM), ("chroot", 161, (0,), E.EPERM),
    ("ioctl TIOCSTI", 16, (0, 0x5412, 0), E.EPERM),
    ("socket(AF_INET)", 41, (2, 1, 0), E.EAFNOSUPPORT), ("socket(AF_NETLINK)", 41, (16, 3, 0), E.EAFNOSUPPORT),
    ("socket(AF_VSOCK)", 41, (40, 1, 0), E.EAFNOSUPPORT), ("socket(AF_ALG)", 41, (38, 5, 0), E.EAFNOSUPPORT),
]
bad = 0
for name, nr, args, want in checks:
    got = sc(nr, *args)
    if got != want:
        bad += 1; print("FAIL  %s: errno %s, expected %s" % (name, E.errorcode.get(got, got), E.errorcode[want]))
# what must keep working
s = socket.socket(socket.AF_UNIX); s.close()
a, b = socket.socketpair(); a.close(); b.close()
if os.fork() == 0: os._exit(0)
os.wait()
st = open("/proc/self/status").read()
for want in ("NoNewPrivs:\t1", "Seccomp:\t2", "CapEff:\t0000000000000000", "CapBnd:\t0000000000000000"):
    if want not in st:
        bad += 1; print("FAIL  /proc/self/status lacks", want.replace("\t", " "))
print("%s  seccomp filter and jail: %d calls checked, %d wrong" % ("FAIL" if bad else "OK   ", len(checks), bad))
sys.exit(1 if bad else 0)'
