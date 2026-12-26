# OpenVPN server for integration tests.
# Pinned by default to the newest Alpine release that ships OpenVPN 2.6.x
# (2.6.23 at the time of writing), the line this suite targets. Don't use
# alpine:latest: it moves to a new OpenVPN line on its own. The openvpn-tcp-27
# service overrides the version to get OpenVPN 2.7.x (see compose.yaml).
# gen-pki.sh reads the default from here.
ARG ALPINE_VERSION=3.23
FROM alpine:${ALPINE_VERSION}

RUN apk add --no-cache openvpn iproute2 socat

EXPOSE 1194/udp 1195/udp 1196/udp 1197/udp 1198/tcp 1199/tcp

# Entrypoint backgrounds a TCP echo on :8080 (reachable as 10.8.0.1:8080 once
# tun0 is up) for the data-path tests, then runs openvpn in the
# foreground as PID 1.
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
CMD ["/entrypoint.sh"]
