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
RUN rm -f /usr/lib/chromium/chrome-sandbox \
 && find / -xdev -perm /6000 -type f -exec chmod ug-s {} + \
 && ! find / -xdev -perm /6000 -type f | grep -q .
COPY run launch contents open-one init netprobe fsprobe mkbenign /opt/filia/
COPY --from=sensor-build /filia-sensor /sensor.bpf.o /opt/filia/
RUN chmod 0755 /opt/filia/run /opt/filia/launch /opt/filia/contents /opt/filia/open-one /opt/filia/init \
      /opt/filia/netprobe /opt/filia/fsprobe /opt/filia/mkbenign /opt/filia/filia-sensor \
 && chmod 0644 /opt/filia/sensor.bpf.o
