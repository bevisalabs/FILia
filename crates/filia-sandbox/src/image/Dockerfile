# FILia sandbox image: the real programs that people use to open archives,
# PDFs, photos, videos and audio, plus strace to record what they do. Built once with
# `filia sandbox build` (the only step that needs a network connection);
# every run afterwards uses the local image with --network=none.
FROM ubuntu:24.04
RUN sed -i 's/^Components: main restricted$/Components: main restricted universe multiverse/' /etc/apt/sources.list.d/ubuntu.sources \
 && apt-get update -q \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      7zip unrar libarchive-tools unzip poppler-utils strace file \
      ffmpeg imagemagick libimage-exiftool-perl libjpeg-turbo-progs \
 && rm -rf /var/lib/apt/lists/*
# An unprivileged user with a home full of canaries: files that malware likes
# to plant or change. They are writable on purpose, so that an attempt lands
# in the container's own layer, where `filia sandbox` sees it afterwards.
RUN userdel -r ubuntu 2>/dev/null; useradd -m -u 1000 -s /bin/sh sandbox \
 && mkdir -p /sandbox/in /sandbox/out /home/sandbox/.ssh /home/sandbox/.config/autostart \
      /home/sandbox/.local/bin /home/sandbox/Desktop \
      "/home/sandbox/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup" \
 && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFILiaCanaryKeyFILiaCanaryKeyFILiaCanary canary@filia' > /home/sandbox/.ssh/authorized_keys \
 && echo '# FILia canary' >> /home/sandbox/.bashrc \
 && echo '# FILia canary' >> /home/sandbox/.profile \
 && chown -R sandbox:sandbox /home/sandbox /sandbox/out \
 && chmod 0755 /sandbox/in
COPY --chmod=0755 run launch contents open-one /opt/filia/
LABEL org.opencontainers.image.title="filia-sandbox" \
      org.opencontainers.image.description="Opens archives, PDFs and media with the real programs for FILia, under strace"
USER sandbox
WORKDIR /sandbox/out
