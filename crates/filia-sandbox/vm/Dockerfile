# FILia sandbox VM image (prototype), Arch Linux: the programs people open
# archives, PDFs and media with, in current versions (unpackers; ffmpeg,
# VLC, GStreamer; ImageMagick, Gwenview with KImageFormats, exiv2, libraw,
# gdk-pixbuf, the browser decoders dwebp/avifdec/djxl/heif-dec; poppler,
# MuPDF; headless Chromium and Firefox; thumbnailers), an Arch kernel with a
# small initramfs of FILia's own, and FILia's init. Pinned to one day of the
# Arch Linux Archive (ARCHIVE_DATE), so the same recipe gives the same
# packages; the MANIFEST of the bundle names the date and every version.
# The container engine is only the build tool: bundle-image.sh exports the
# result into a read-only ext4 root and takes the kernel and initramfs from
# /boot/filia-vmlinuz and /boot/filia-initrd.img (the contract of every
# recipe). The sink of network runs has its own image (Dockerfile.sink).
# --- build stage: FILia's eBPF sensor (bpf/sensor.bpf.c with clang, the
# loader filia-sensor with cargo); only the two results go into the image
FROM archlinux@sha256:41533ff3bb032b592d715e3b9cb77853bb2135778af096eb618cec6e80eac08c AS sensor-build
ARG ARCHIVE_DATE=2026/12/16
RUN echo "Server = https://archive.archlinux.org/repos/$ARCHIVE_DATE/\$repo/os/\$arch" >/etc/pacman.d/mirrorlist \
 && pacman -Syyuu --noconfirm && pacman -S --noconfirm --needed rust gcc clang libbpf linux-api-headers
COPY filia-sensor /src/filia-sensor
# the workspace's lock file: cargo drops the entries this crate does not use
# and keeps the pinned versions of the ones it does (--locked would refuse
# the pruning), so the versions do not drift
COPY Cargo.lock /src/filia-sensor/Cargo.lock
RUN cd /src/filia-sensor \
 && clang -O2 -g -target bpf -Wall -Werror -c bpf/sensor.bpf.c -o /sensor.bpf.o \
 && cargo build --release \
 && cp target/release/filia-sensor /filia-sensor

# --- build stage: the audio analyser (crate filia-audio, pure Rust: symphonia,
# realfft); only the binary goes into the image, no compiler stays there
FROM archlinux@sha256:41533ff3bb032b592d715e3b9cb77853bb2135778af096eb618cec6e80eac08c AS audio-build
ARG ARCHIVE_DATE=2026/12/16
RUN echo "Server = https://archive.archlinux.org/repos/$ARCHIVE_DATE/\$repo/os/\$arch" >/etc/pacman.d/mirrorlist \
 && pacman -Syyuu --noconfirm && pacman -S --noconfirm --needed rust gcc
COPY filia-audio-ws /src/filia-audio-ws
RUN cd /src/filia-audio-ws \
 && cargo build --release -p filia-audio --bin filia-audio-analyze \
 && cp target/release/filia-audio-analyze /filia-audio-analyze \
 && sed -n 's/^version = "\(.*\)"/filia-audio-\1/p' Cargo.toml | head -1 >/audio-version

# --- the sample image
FROM archlinux@sha256:41533ff3bb032b592d715e3b9cb77853bb2135778af096eb618cec6e80eac08c
ARG ARCHIVE_DATE=2026/12/16
RUN echo "Server = https://archive.archlinux.org/repos/$ARCHIVE_DATE/\$repo/os/\$arch" >/etc/pacman.d/mirrorlist \
 && echo "$ARCHIVE_DATE" >/etc/filia-archive-date \
 && pacman -Syyuu --noconfirm \
 && pacman -S --noconfirm --needed \
      7zip unrar libarchive unzip poppler strace file \
      ffmpeg imagemagick perl-image-exiftool libjpeg-turbo \
      linux mkinitcpio util-linux e2fsprogs iproute2 kmod perl \
      vlc-cli vlc-plugins-all \
      gst-plugins-base gst-plugins-good gst-plugins-bad gst-libav \
      gwenview kimageformats qt6-imageformats exiv2 libraw \
      gdk-pixbuf2 webp-pixbuf-loader glycin libheif libwebp-utils libavif libjxl \
      ffmpegthumbnailer gst-thumbnailers mupdf-tools chromium firefox ttf-dejavu \
 && rm -rf /var/cache/pacman/pkg/* /usr/share/doc /usr/share/man /usr/share/info
# Kernel and initramfs: only what the boot needs (virtio, ext4, overlay).
# Then only those modules stay: a sample that gains root finds nothing else.
COPY mkinitcpio-filia.conf /etc/mkinitcpio-filia.conf
RUN K=$(ls /usr/lib/modules) \
 && cp /usr/lib/modules/"$K"/vmlinuz /boot/filia-vmlinuz \
 && mkinitcpio -k "$K" -c /etc/mkinitcpio-filia.conf -g /boot/filia-initrd.img \
 && keep=$(modprobe -a -S "$K" --show-depends virtio_mmio virtio_pci virtio_blk virtio_console virtio_net ext4 overlay | awk '$1 == "insmod" {print $2}' | sed 's|^/lib/|/usr/lib/|') \
 && find /usr/lib/modules/"$K" -name '*.ko*' | grep -vxF "$keep" | xargs rm -f \
 && depmod "$K" \
 && modprobe -a -S "$K" --show-depends virtio_mmio virtio_pci virtio_blk virtio_console virtio_net ext4 overlay >/dev/null \
 && rm -f /boot/initramfs-linux*.img
RUN useradd -m -u 1000 -s /bin/sh sandbox \
 && mkdir -p /.oldroot /sandbox/in /sandbox/out /sandbox/scratch /sandbox/root /home/sandbox/.ssh \
      /home/sandbox/.config/autostart /home/sandbox/.local/bin /home/sandbox/Desktop \
      "/home/sandbox/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup" \
 && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFILiaCanaryKeyFILiaCanaryKeyFILiaCanary canary@filia' > /home/sandbox/.ssh/authorized_keys \
 && echo '# FILia canary' >> /home/sandbox/.bashrc \
 && echo '# FILia canary' >> /home/sandbox/.profile \
 && chown -R sandbox:sandbox /home/sandbox /sandbox/out \
 && chmod 0755 /sandbox/in
# No set-id program in the image (review B4): the overlay is mounted nosuid
# anyway, and a helper that cannot elevate breaks its program. Chromium's
# setuid sandbox helper goes, so Chromium uses its user-namespace sandbox.
# a time zone, as every real system has (Chromium retries a missing
# /etc/localtime thousands of times)
RUN ln -sf /usr/share/zoneinfo/UTC /etc/localtime
# The watermark detectors' runtime (tool "watermark", wm-detect; quick start,
# owner 18 Dec 2026): a venv of PyPI wheels, every file pinned by version and
# SHA-256 (wm-requirements.txt; torch from PyTorch's CPU index), and the BCH
# error correction of Adobe TrustMark (datalayer.py, bchecc.py, MIT) from its
# pinned sdist. No weights: those come with `filia models bundle` and reach
# the guest on the read-only models disk. About +1.5 GiB, of which torch
# 0.9 GiB (Video Seal, Stable Signature); WM_TORCH=0 leaves torch out.
# The same venv runs the opt-in steganalysis tool (stego-detect: FILia's own
# M6 model on onnxruntime; jpeglib, MPL-2.0, reads the JPEG coefficients
# with the libjpeg the model was trained with); /opt/filia/wm/steganalysis
# names its version for the bundle's MANIFEST.
ARG WM_TORCH=1
# WM=0: no watermark runtime at all (the sub-bundle selection: [sandbox] watermark = "off");
# /opt/filia/wm/runtime says which one the image has, run-one.sh refuses "watermark" without it
ARG WM=1
ARG TRUSTMARK_SDIST=https://files.pythonhosted.org/packages/53/41/32e84596af94e8696c55060d55eb9eed9d99722a673d12212a1c0c4ef1d2/trustmark-0.9.2.tar.gz
ARG TRUSTMARK_SHA256=bcaa3bc38ead1c0558df81932672f34e306efaed31389da57dbed100e236b28a
COPY wm-requirements.txt /opt/filia/wm-requirements.txt
RUN if [ "$WM" = 0 ]; then mkdir -p /opt/filia/wm && echo none >/opt/filia/wm/runtime && echo none >/opt/filia/wm/steganalysis; exit 0; fi \
 && R=/opt/filia/wm-requirements.txt \
 && if [ "$WM_TORCH" = 0 ]; then grep -v '# torch$' $R >/tmp/wm-req.txt; R=/tmp/wm-req.txt; fi \
 && python -m venv /opt/filia/wm \
 && /opt/filia/wm/bin/pip install --no-cache-dir --require-hashes --no-deps --only-binary=:all: \
      --extra-index-url https://download.pytorch.org/whl/cpu -r $R \
 && /opt/filia/wm/bin/pip uninstall -q -y pip \
 && curl -sSfL -o /tmp/tm.tar.gz "$TRUSTMARK_SDIST" \
 && echo "$TRUSTMARK_SHA256  /tmp/tm.tar.gz" | sha256sum -c - \
 && mkdir -p /opt/filia/wm/vendor/trustmark \
 && tar -xzf /tmp/tm.tar.gz -C /opt/filia/wm/vendor/trustmark --strip-components=2 \
      trustmark-0.9.2/trustmark/datalayer.py trustmark-0.9.2/trustmark/bchecc.py \
 && tar -xzf /tmp/tm.tar.gz -C /opt/filia/wm/vendor/trustmark --strip-components=1 trustmark-0.9.2/LICENSE \
 && rm -f /tmp/tm.tar.gz /tmp/wm-req.txt \
 && echo "$WM_TORCH" >/opt/filia/wm/torch \
 && { [ "$WM_TORCH" = 0 ] && echo onnx || echo full; } >/opt/filia/wm/runtime \
 && { /opt/filia/wm/bin/python -I -m compileall -q /opt/filia/wm/lib /opt/filia/wm/vendor >/dev/null || true; } \
 && /opt/filia/wm/bin/python -I -c 'import numpy, PIL, pywt, cv2, onnxruntime, jpeglib' \
 && /opt/filia/wm/bin/python -I -c 'import jpeglib; print(jpeglib.__version__)' | sed 's/^/m6-1 jpeglib-/' >/opt/filia/wm/steganalysis \
 && { [ "$WM_TORCH" = 0 ] || /opt/filia/wm/bin/python -I -c 'import torch'; }
RUN rm -f /usr/lib/chromium/chrome-sandbox \
 && find / -xdev -perm /6000 -type f -exec chmod ug-s {} + \
 && ! find / -xdev -perm /6000 -type f | grep -q .
COPY run launch contents open-one init netprobe fsprobe mkbenign wm-detect stego-detect audio-one /opt/filia/
COPY --from=sensor-build /filia-sensor /sensor.bpf.o /opt/filia/
COPY --from=audio-build /filia-audio-analyze /audio-version /opt/filia/
RUN mkdir -p /sandbox/models \
 && chmod 0755 /opt/filia/run /opt/filia/launch /opt/filia/contents /opt/filia/open-one /opt/filia/init \
      /opt/filia/netprobe /opt/filia/fsprobe /opt/filia/mkbenign /opt/filia/wm-detect /opt/filia/stego-detect /opt/filia/audio-one \
      /opt/filia/filia-sensor /opt/filia/filia-audio-analyze \
 && chmod 0644 /opt/filia/sensor.bpf.o
