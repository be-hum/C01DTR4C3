# The tools of the PoC stage (SPEC 11.9). vh builds this by itself when it is needed and names it after this file's hash.
# Fixed by two things: the base image's digest, and the day the packages are taken from. To update the tools, change both.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG SNAPSHOT=20261220T000000Z
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
# The base image has no CA certificates yet. apt checks the archive's signature on everything it installs, so the certificate
# check is left out for this step only.
RUN sed -i -E "s#^URIs:.*#URIs: https://snapshot.ubuntu.com/ubuntu/${SNAPSHOT}#" /etc/apt/sources.list.d/ubuntu.sources \
 && printf 'APT::Install-Recommends "false";\n' > /etc/apt/apt.conf.d/90coldtrace \
 && apt-get -o Acquire::https::Verify-Peer=false -o Acquire::https::Verify-Host=false update \
 && apt-get -o Acquire::https::Verify-Peer=false -o Acquire::https::Verify-Host=false install -y \
      ca-certificates python3 python3-pip gdb gdb-multiarch strace ltrace gcc libc6-dev binutils make tmux file xxd \
      util-linux procps iproute2 netcat-openbsd qemu-user \
      libc6-armhf-cross libc6-arm64-cross \
 && apt-get clean
# The package lists stay: `request` (infra/lab_fetch.py) looks packages up in them, from the same day as the tools.
CMD ["/usr/bin/bash"]
