# Everything the Kubernetes steps need, in one pinned image: nothing is
# installed on the developer's machine (see docs/testing.md, Smart App Control).
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk add --no-cache \
      cosign=2.6.3-r1 helm=3.19.0-r7 kind=0.30.0-r7 kubectl=1.34.2-r6 syft=1.38.0-r6 \
      docker-cli bash curl jq git openssl
# Not root. Group 0 because the Docker socket is root:root 660, and kind needs it;
# access to that socket is root on the host in all but name, so only trusted commands
# run here (dev.py's own).
ARG UID=10001
RUN adduser -D -u "$UID" -G root -h /home/tools tools
USER $UID
WORKDIR /work
