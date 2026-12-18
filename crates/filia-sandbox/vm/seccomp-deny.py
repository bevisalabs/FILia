#!/usr/bin/env python3
"""Writes FILia's extra seccomp filter for QEMU (prototype) as raw BPF.

    seccomp-deny.py OUT.bpf        then: bwrap --seccomp 9 ... 9<OUT.bpf

It stacks on QEMU's own filter (-sandbox on); both apply. It closes host
kernel interfaces that a VMM never needs and that are frequent targets of
privilege-escalation exploits:
  * anything but x86_64 (and the x32 ABI): kill
  * io_uring_*: ENOSYS, QEMU then uses epoll/ppoll instead
  * clone3: ENOSYS (its flags cannot be inspected; glibc falls back to clone)
  * clone with any CLONE_NEW* flag, unshare, setns, mount API: EPERM
  * bpf, perf_event_open, userfaultfd, keyrings, modules, kexec, ptrace,
    process_vm_*, handle-based opens, swap, reboot, iopl/ioperm, syslog: EPERM
  * socket/socketpair for any family but AF_UNIX: EAFNOSUPPORT
The Rust backend will generate the same with `seccompiler` (Apache-2.0).
"""
import struct, sys

AUDIT_ARCH_X86_64 = 0xC000003E
RET_ALLOW, RET_KILL, RET_ERRNO = 0x7FFF0000, 0x80000000, 0x00050000
ENOSYS, EPERM, EAFNOSUPPORT = 38, 1, 97
LD_W_ABS, JEQ_K, JGE_K, JSET_K, RET_K = 0x20, 0x15, 0x35, 0x45, 0x06

ENOSYS_CALLS = {"io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
                "clone3": 435}
EPERM_CALLS = {
    "unshare": 272, "setns": 308, "mount": 165, "umount2": 166, "pivot_root": 155,
    "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432,
    "fspick": 433, "mount_setattr": 442, "bpf": 321, "perf_event_open": 298,
    "userfaultfd": 323, "keyctl": 250, "add_key": 248, "request_key": 249,
    "init_module": 175, "finit_module": 313, "delete_module": 176, "kexec_load": 246,
    "kexec_file_load": 320, "ptrace": 101, "process_vm_readv": 310,
    "process_vm_writev": 311, "name_to_handle_at": 303, "open_by_handle_at": 304,
    "swapon": 167, "swapoff": 168, "reboot": 169, "acct": 163, "iopl": 172,
    "ioperm": 173, "syslog": 103, "quotactl": 179, "lookup_dcookie": 212, "vhangup": 153,
}
NR_CLONE, NR_SOCKET, NR_SOCKETPAIR = 56, 41, 53
CLONE_NEW_ANY = 0x00020000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x10000000 | 0x20000000 | 0x40000000 | 0x00000080
AF_UNIX = 1
OFF_NR, OFF_ARCH, OFF_ARG0 = 0, 4, 16   # struct seccomp_data, little-endian low word of args[0]

prog = []
def ins(code, k, jt=0, jf=0): prog.append((code, jt, jf, k))

ins(LD_W_ABS, OFF_ARCH)
ins(JEQ_K, AUDIT_ARCH_X86_64, 1, 0)
ins(RET_K, RET_KILL)
ins(LD_W_ABS, OFF_NR)
ins(JGE_K, 0x40000000, 0, 1)            # x32 ABI
ins(RET_K, RET_KILL)
for nr in sorted(ENOSYS_CALLS.values()):
    ins(JEQ_K, nr, 0, 1); ins(RET_K, RET_ERRNO | ENOSYS)
for nr in sorted(EPERM_CALLS.values()):
    ins(JEQ_K, nr, 0, 1); ins(RET_K, RET_ERRNO | EPERM)
# clone: refuse namespace flags
ins(JEQ_K, NR_CLONE, 0, 4)
ins(LD_W_ABS, OFF_ARG0)
ins(JSET_K, CLONE_NEW_ANY, 0, 1)
ins(RET_K, RET_ERRNO | EPERM)
ins(RET_K, RET_ALLOW)
# socket, socketpair: AF_UNIX only (the accumulator holds the nr again here)
ins(JEQ_K, NR_SOCKET, 1, 0)
ins(JEQ_K, NR_SOCKETPAIR, 0, 4)
ins(LD_W_ABS, OFF_ARG0)
ins(JEQ_K, AF_UNIX, 0, 1)
ins(RET_K, RET_ALLOW)
ins(RET_K, RET_ERRNO | EAFNOSUPPORT)
ins(RET_K, RET_ALLOW)

with open(sys.argv[1], "wb") as f:
    for code, jt, jf, k in prog:
        f.write(struct.pack("<HBBI", code, jt, jf, k))
print(f"{len(prog)} instructions, {len(ENOSYS_CALLS) + len(EPERM_CALLS) + 3} calls filtered")
