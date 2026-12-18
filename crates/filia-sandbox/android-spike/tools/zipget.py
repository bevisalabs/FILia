#!/usr/bin/env python3
"""Fetch single members of a remote zip with HTTP range requests. usage: zipget.py URL member... (into cwd)"""
import sys, urllib.request, zipfile, io
url = sys.argv[1]
class R(io.RawIOBase):
    def __init__(s, u):
        s.u = u; s.p = 0
        r = urllib.request.urlopen(urllib.request.Request(u, headers={'Range': 'bytes=0-0'}))
        s.n = int(r.headers['Content-Range'].split('/')[1]); s.u = r.geturl()
    def seekable(s): return True
    def readable(s): return True
    def tell(s): return s.p
    def seek(s, o, w=0): s.p = o if w == 0 else s.p + o if w == 1 else s.n + o; return s.p
    def readinto(s, b):
        if s.p >= s.n: return 0
        e = min(s.p + len(b), s.n) - 1
        d = urllib.request.urlopen(urllib.request.Request(s.u, headers={'Range': f'bytes={s.p}-{e}'})).read()
        b[:len(d)] = d; s.p += len(d); return len(d)
z = zipfile.ZipFile(io.BufferedReader(R(url), 1 << 20))
print([(i.filename, i.file_size) for i in z.infolist()])
for m in sys.argv[2:]:
    open(m, 'wb').write(z.read(m)); print('got', m)
