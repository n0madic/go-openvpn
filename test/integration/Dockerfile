# OpenVPN server for integration tests.
# Pinned to the newest Alpine release that ships OpenVPN 2.6.x (2.6.23 at the
# time of writing), the line this suite targets. Don't use alpine:latest: it
# moves to a new OpenVPN line on its own. Alpine 3.24+ ships 2.7.x, where
# TestRealRekey fails since 2.7.10 (see the comment on that test).
FROM alpine:3.23

RUN apk add --no-cache openvpn iproute2 socat

EXPOSE 1194/udp 1195/udp 1196/udp 1197/udp 1198/tcp

# Entrypoint backgrounds a TCP echo on :8080 (reachable as 10.8.0.1:8080 once
# tun0 is up) for the netstack integration test, then runs openvpn in the
# foreground as PID 1.
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
CMD ["/entrypoint.sh"]
