#!/usr/bin/env python3
"""Start Cuttlefish's sensors_simulator (from the user's host package) for the own launcher.
The guest's sensors HAL waits on two virtio consoles (control hvc18, data hvc19) for it; without
it system_server blocks on 'sensorservice' and Android never finishes booting. QEMU connects the
consoles as pipe chardevs (PREFIX_control.in/.out, PREFIX_data.in/.out); this opens the FIFOs
read-write (no blocking open), adds dummy WebRTC and kernel-event descriptors, and execs it.
Usage: sensors-sim.py SENSORS_SIMULATOR PREFIX
"""
import os, socket, subprocess, sys

binary, prefix = sys.argv[1], sys.argv[2]
for ch in ("control", "data"):
    for d in ("in", "out"):
        p = f"{prefix}_{ch}.{d}"
        if not os.path.exists(p):
            # 0660: under the run dir's default ACL the group bits are the ACL mask, and QEMU's
            # uid (a named entry there) must open the FIFOs; nobody else can reach the dir
            os.mkfifo(p, 0o660)
fd = {k: os.open(f"{prefix}_{v}", os.O_RDWR) for k, v in
      (("control_from_guest", "control.out"), ("control_to_guest", "control.in"),
       ("data_from_guest", "data.out"), ("data_to_guest", "data.in"))}
web_host, web_sim = socket.socketpair()
kr, kw = os.pipe()
args = [binary] + [f"--{k}_fd={v}" for k, v in fd.items()] + \
       [f"--webrtc_fd={web_sim.fileno()}", f"-kernel_events_fd={kr}", "--device_type=1"]
p = subprocess.Popen(args, pass_fds=list(fd.values()) + [web_sim.fileno(), kr])
p.wait()
