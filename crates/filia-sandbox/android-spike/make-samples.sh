#!/bin/bash
# Make the benign trigger files for spike step A.2.5 into ./samples/ (re-runnable).
# Host ffmpeg for images/audio/video, python3 for PDF/ZIP/EXIF, a throwaway
# Debian container (libheif-examples) for HEIC.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
S="$HERE/samples"; mkdir -p "$S"; cd "$S"
ff() { ffmpeg -hide_banner -loglevel error -y "$@"; }
SRC="testsrc2=size=320x240:rate=25"
ff -f lavfi -i "$SRC" -frames:v 1 base.png
cp base.png sample.png
ff -i base.png -c:v libwebp sample.webp
ff -i base.png -q:v 3 plain.jpg
ff -i base.png -c:v libaom-av1 -still-picture 1 -cpu-used 8 sample.avif
ff -f lavfi -i "$SRC" -f lavfi -i "sine=f=440:d=3" -t 3 -c:v libx264 -pix_fmt yuv420p -c:a aac sample_h264.mp4
ff -f lavfi -i "$SRC" -t 3 -c:v libx265 -tag:v hvc1 -pix_fmt yuv420p -x265-params log-level=error sample_hevc.mp4
ff -f lavfi -i "$SRC" -f lavfi -i "sine=f=440:d=3" -t 3 -c:v libvpx-vp9 -deadline realtime -cpu-used 8 -c:a libopus sample_vp9.mkv
ff -f lavfi -i "sine=f=440:d=3" -c:a libmp3lame sample.mp3
ff -f lavfi -i "sine=f=440:d=3" -c:a flac sample.flac
python3 -I - "$S" <<'PY'
import struct, sys, zipfile, os
d = sys.argv[1]
# JPEG with an EXIF APP1 (Make/Model/DateTime, little-endian TIFF)
def ifd(entries):
    out = struct.pack('<H', len(entries)); data = b''; off = 8 + 2 + 12*len(entries) + 4
    for tag, val in entries:
        v = val.encode() + b'\0'
        out += struct.pack('<HHII', tag, 2, len(v), off + len(data)); data += v
    return out + struct.pack('<I', 0) + data
tiff = b'II*\0' + struct.pack('<I', 8) + ifd([(0x010F, 'FILia'), (0x0110, 'spike'), (0x0132, '2026:12:18 00:00:00')])
app1 = b'Exif\0\0' + tiff
j = open(os.path.join(d, 'plain.jpg'), 'rb').read()
open(os.path.join(d, 'sample_exif.jpg'), 'wb').write(j[:2] + b'\xff\xe1' + struct.pack('>H', len(app1) + 2) + app1 + j[2:])
# minimal one-page PDF with text
objs = ['<< /Type /Catalog /Pages 2 0 R >>', '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
        None, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>']
stream = b'BT /F1 18 Tf 40 100 Td (FILia benign PDF) Tj ET'
objs[3] = '<< /Length %d >>\nstream\n' % len(stream) + stream.decode() + '\nendstream'
pdf = b'%PDF-1.4\n'; offs = []
for i, o in enumerate(objs, 1):
    offs.append(len(pdf)); pdf += b'%d 0 obj\n%s\nendobj\n' % (i, o.encode())
x = len(pdf)
pdf += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objs) + 1) + b''.join(b'%010d 00000 n \n' % o for o in offs)
pdf += b'trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(objs) + 1, x)
open(os.path.join(d, 'sample.pdf'), 'wb').write(pdf)
with zipfile.ZipFile(os.path.join(d, 'sample.zip'), 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('readme.txt', 'FILia benign archive\n'); z.write(os.path.join(d, 'sample.png'), 'img/sample.png')
PY
if [ ! -s sample.heic ]; then
  docker run --rm -v "$S":/s -w /s mirror.gcr.io/library/debian:bookworm bash -c \
    "apt-get update -qq && apt-get install -y -qq --no-install-recommends libheif-examples >/dev/null && heif-enc -q 60 -o sample.heic plain.jpg && chown $(id -u):$(id -g) sample.heic"
fi
rm -f base.png plain.jpg
ls -l "$S"; sha256sum "$S"/* > "$HERE/samples.sha256"
