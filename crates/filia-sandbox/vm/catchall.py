"""The sink's TCP catch-all (prototype): every connection the sample VM
makes, to any address and port, lands here (nft redirect to :9). Logs one
line per connection, tagged with slot and run: the original target
(SO_ORIGINAL_DST) and the first bytes, hex-escaped. Answers what looks like HTTP with an empty 200, so a
downloader shows its next step. Runs as root in the throw-away sink VM."""
import socket, struct, sys, threading, time

MAX_OPEN = 256          # connections handled at once per slot (review A25)
slots_free = threading.BoundedSemaphore(MAX_OPEN)

TAG = sys.argv[1] if len(sys.argv) > 1 else "s0 run"   # "slot run", from the sink

SO_ORIGINAL_DST = 80

def handle(c, peer):
    try:
        raw = c.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port, ip = struct.unpack_from("!2xH4s", raw)
        dst = f"{socket.inet_ntoa(ip)}:{port}"
    except OSError:
        dst = "?"
    c.settimeout(3)
    data = b""
    try:
        data = c.recv(4096)
        if data[:4] in (b"GET ", b"POST", b"HEAD", b"PUT "):
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    except OSError:
        pass
    finally:
        c.close()
        slots_free.release()
    print(f"FILIA-TCP {TAG} {time.time():.3f} from={peer[0]}:{peer[1]} to={dst} "
          f"len={len(data)} first={data[:512].hex()}", flush=True)

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9))
s.listen(512)
while True:
    c, peer = s.accept()
    if not slots_free.acquire(blocking=False):
        print(f"FILIA-TCP {TAG} {time.time():.3f} dropped: more than {MAX_OPEN} open", flush=True)
        c.close()
        continue
    threading.Thread(target=handle, args=(c, peer), daemon=True).start()
