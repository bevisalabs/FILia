#!/usr/bin/env python3
"""Start Cuttlefish's modem_simulator (from the user's host package) for the own launcher's mobile
link. The guest's RIL connects over vsock to host port PORT (Cuttlefish: 9600); the user-space
vsock backend (vhost_device_vsock, uds-path UDS) turns that into a connection to the Unix socket
UDS_PORT. This creates that socket listening and passes it to the simulator (-server_fds), as
run_cvd does. The simulator reads Cuttlefish's instance config (CUTTLEFISH_CONFIG_FILE).
Usage: modem-sim.py MODEM_SIMULATOR UDS PORT
"""
import os, socket, subprocess, sys

binary, uds, port = sys.argv[1], sys.argv[2], sys.argv[3]
path = f"{uds}_{port}"
try:
    os.unlink(path)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(4)
os.set_inheritable(srv.fileno(), True)
p = subprocess.Popen([binary, "-sim_type=1", f"-server_fds={srv.fileno()}"], pass_fds=[srv.fileno()])
p.wait()
