# FILia Android spike: Debian runner with the Cuttlefish host packages.
# Build:  ~/.cache/filia-android/runner/build-runner.sh   (copies ../debs/*.deb here first)
# Run:    see ~/.cache/filia-android/spike.sh (devices /dev/kvm, /dev/vhost-vsock,
#         /dev/vhost-net, /dev/net/tun; cap NET_ADMIN for the taps inside the
#         container's own network namespace; the instance dir bind-mounted as /cf).
#
# Same Debian release as the package build (bookworm), so the shared-library
# dependencies the debs were built against are satisfied.
FROM mirror.gcr.io/library/debian:bookworm

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends \
      ca-certificates sudo procps psmisc iproute2 iputils-ping file jq less \
      e2fsprogs f2fs-tools tcpdump strace python3 unzip libarchive-tools time \
      libasound2 libpulse0 libvulkan1

# DEBS=local (default): the debs built from source by ../build-debs.sh.
# DEBS=apt: upstream's published "stable" channel (same source), only as a
# stop-gap while the source build runs; the report records which one was used.
ARG DEBS=local
COPY debs/ /tmp/debs/
RUN if [ "$DEBS" = apt ]; then \
      apt-get install -y --no-install-recommends curl gnupg \
      && curl -fsSL https://us-apt.pkg.dev/doc/repo-signing-key.gpg -o /etc/apt/keyrings/android-cuttlefish-artifacts.asc \
      && echo "deb [signed-by=/etc/apt/keyrings/android-cuttlefish-artifacts.asc] https://us-apt.pkg.dev/projects/android-cuttlefish-artifacts android-cuttlefish main" > /etc/apt/sources.list.d/cf.list \
      && apt-get update && apt-get install -y --no-install-recommends cuttlefish-base cuttlefish-user; \
    else \
      apt-get install -y --no-install-recommends -f /tmp/debs/cuttlefish-base_*.deb /tmp/debs/cuttlefish-user_*.deb; \
    fi \
 && dpkg-query -W cuttlefish-base cuttlefish-user > /etc/filia-cf-debs.txt && echo "source: $DEBS" >> /etc/filia-cf-debs.txt \
 && rm -rf /tmp/debs /var/lib/apt/lists/*

# Unprivileged user that runs launch_cvd: in groups kvm, cvdnetwork, render
# (the packages create cvdnetwork). The container root only runs the
# cuttlefish-host-resources service (taps/bridge in the container netns).
# The kvm gid must match the host's /dev/kvm group: passed as build arg.
ARG KVM_GID=990
ARG HOST_UID=1000
RUN if getent group kvm >/dev/null; then groupmod -g ${KVM_GID} kvm; else groupadd -g ${KVM_GID} kvm; fi \
 && if ! getent group render >/dev/null; then groupadd -r render; fi
RUN useradd -m -u ${HOST_UID} -s /bin/bash -G kvm,cvdnetwork,render cvd \
 && echo 'cvd ALL=(root) NOPASSWD: /usr/sbin/service' > /etc/sudoers.d/cvd

COPY entry.sh /usr/local/bin/entry.sh
RUN chmod 0755 /usr/local/bin/entry.sh
WORKDIR /cf
ENTRYPOINT ["/usr/local/bin/entry.sh"]
