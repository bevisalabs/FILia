# FILia sandbox VM image (prototype): the same programs and scripts as the
# container image (../src/image/; bundle-image.sh copies them in), plus an Ubuntu kernel and FILia's own
# init. The container engine is only the build tool here: bundle-image.sh
# exports the result into a read-only ext4 root file system and a kernel,
# and the VM never sees Docker. The only step that needs the network.
# The sink of network runs has its own, smaller image (Dockerfile.sink).
FROM ubuntu:24.04
RUN sed -i 's/^Components: main restricted$/Components: main restricted universe multiverse/' /etc/apt/sources.list.d/ubuntu.sources \
 && apt-get update -q \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      7zip unrar libarchive-tools unzip poppler-utils strace file \
      ffmpeg imagemagick libimage-exiftool-perl libjpeg-turbo-progs \
      linux-image-virtual util-linux e2fsprogs \
      iproute2 \
 && rm -rf /var/lib/apt/lists/*
RUN userdel -r ubuntu 2>/dev/null; useradd -m -u 1000 -s /bin/sh sandbox \
 && mkdir -p /sandbox/in /sandbox/out /sandbox/scratch /sandbox/root /home/sandbox/.ssh \
      /home/sandbox/.config/autostart /home/sandbox/.local/bin /home/sandbox/Desktop \
      "/home/sandbox/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup" \
 && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFILiaCanaryKeyFILiaCanaryKeyFILiaCanary canary@filia' > /home/sandbox/.ssh/authorized_keys \
 && echo '# FILia canary' >> /home/sandbox/.bashrc \
 && echo '# FILia canary' >> /home/sandbox/.profile \
 && chown -R sandbox:sandbox /home/sandbox /sandbox/out \
 && chmod 0755 /sandbox/in
COPY run launch contents open-one init netprobe /opt/filia/
RUN chmod 0755 /opt/filia/*
