# Integration tests against a real OpenVPN server

These tests run the `go-openvpn` client against an actual `openvpn` process
inside Docker. They exist to catch wire-protocol bugs that our in-process
simulator can't (since the simulator only implements the same spec we
coded against).

The Docker image is pinned to `alpine:3.23`, the newest Alpine release that
ships OpenVPN **2.6.x** (2.6.23 at the time of writing). Only the
`openvpn-tcp-27` server runs OpenVPN 2.7.x (`alpine:3.25`). To run everything on
2.7.x, set `ALPINE_VERSION=3.25` in the Dockerfile; since 2.7.10 `TestRealRekey`
is expected to fail there, because the server refuses a rekey that soon after the
handshake (see `Client.Rekey`).

## Requirements

- Docker / Docker Desktop with `compose` plugin
- Linux: just works
- macOS: Docker Desktop 4.x+ — the embedded Linux VM provides `/dev/net/tun`,
  and the container is granted the device + `NET_ADMIN`
- Go 1.25+ (matches the root `go.mod`)

## One-shot CI flow

```bash
cd test/integration
make all          # pki + up + wait + test + down
```

## Step-by-step (for iteration)

```bash
cd test/integration

make pki          # one-time: generate CA + server/client certs + tls-crypt key
make up           # build + start the OpenVPN container in background
make logs         # tail server logs (Ctrl-C to leave running)
make test         # run go test -tags=integration ./...
make bench        # run benchmarks against the live server (see below)
make down         # stop + remove the container
make clean        # also wipe ./pki
```

## Benchmarks

`make bench` runs `benchmark_test.go` against the same live server and skips the
regular tests via `-run=^$`. Raw IPv4+UDP packets go straight into
`Tunnel().Write` / `Read`, to the in-container `socat` UDP echo on 10.8.0.1:8080
(no gVisor):

- `BenchmarkTunnelUDPEchoRoundtrip/{64,512,1400}B` — synchronous RT.
- `BenchmarkTunnelUDPWriteOnly/{64,512,1400}B` — one-way write
  throughput (drains replies after); isolates the encrypt+transport path.

Override the bench filter or duration:

```bash
make bench BENCH=BenchmarkTunnelUDPEchoRoundtrip BENCHTIME=5s
```

The `b.SetBytes` value is the one-way user-payload size, so reported MB/s
matches the classic "one direction" throughput convention. Multiply by 2
for true on-wire round-trip bytes on the echo benches.

## What's tested

`make test` runs two go-test invocations: this directory (core library) and
`cmd/openvpn2socks/` (end-to-end through the SOCKS5 proxy). The second one also
covers the `pkg/netstack` adapter; the userspace TCP/IP stack behind it is tested
upstream in go-tun2net.

### Core library (`test/integration/`)

| Test | What it proves |
|---|---|
| `TestRealHandshakeUDP` | Hard reset → TLS 1.3 → KEY_METHOD 2 → PUSH_REPLY → EKM derivation all work against the real OpenVPN server |
| `TestRealHandshakeTLSAuth` | Same handshake + ICMP data path against the **tls-auth** server (UDP/1196, HMAC-only control channel, SHA1 default, client `key-direction 1`) — proves the swap_hmac wire order and digest-size HMAC key interoperate with real OpenVPN |
| `TestRealTLSAuthKeyDirectionNormal` | Client `key-direction 0` (Normal) against the **tls-auth** server whose own direction is 1 (UDP/1197) — an explicit Normal client can complete the handshake and ping the gateway |
| `TestRealTLSAuthKeyDirectionMismatchFails` | Negative control: the wrong orientation (Normal vs the direction-0 server, Inverse or unset vs the direction-1 server) fails the handshake, so the direction is honoured rather than ignored |
| `TestRealCipherNegotiation` | NCP: client pins AES-256-GCM / CHACHA20-POLY1305 / AES-128-GCM in turn, server agrees |
| `TestRealPingGateway` | Full data path: AEAD seal/open round-trip via the actual TUN device + container kernel ICMP responder |
| `TestRealExitNotify` | `Client.Close()` makes the server log `CC-EEN exit message received by peer` (explicit-exit-notify is reaching the wire) |
| `TestRealCustomTransport` | Handshake + ICMP data path over a caller-supplied `Config.DialTransport` instead of the built-in dialer |
| `TestRealDialFailsOverToHealthyEndpoint` | `Config.Endpoints`: `Dial` moves on from a refusing TCP endpoint to the real UDP server |
| `TestRealDialAllEndpointsDead` | With no live endpoint `Dial` reports every endpoint's failure instead of hanging |
| `TestRealReconnectFailsOverToNextEndpoint` | The endpoint in use dies; the forced reconnect comes up through the next one |
| `TestRealRekey` | Three `Client.Rekey()` soft-resets under a ping every 10ms: no ping is lost, and data moves to the new key-id only after the server has used it |
| `TestRealTCPServerInitiatedRekey` | Three **server-initiated** rekeys over **TCP** (TCP/1198, `reneg-sec 5`) without a lost ping or the server dropping the connection — over TCP any stray control packet on the old key-id is a fatal TLS error |
| `TestRealTCPBackToBackRekey` | Five `Client.Rekey()` in a row over **TCP** right after the handshake: each one sends the last ACK of the previous key exchange first, without which the server drops the connection |
| `TestRealRekeyFailsAfterAccept` | The server accepts a `Client.Rekey()` but its TLS packets are lost: the call ends with its ctx, and AutoReconnect replaces the session, whose control channel is dead by then |
| `TestRealRekeyAbortedBeforeAnswer` | The same with every answer of the server lost until the call has ended: the server repeats its `SOFT_RESET`, the rekey is finished after all, and no ping is lost |
| `TestRealProbeFindsDeadTunnel` | With `DataPathProbe` on and one-way UDP only: a healthy session lasts although nothing comes back; once the server drops everything for the client but its own PINGs, the unanswered probes end the session. Takes about 35s |
| `TestRealTCPRefusedRekey` | OpenVPN 2.7.10+ (TCP/1199) refuses a `Client.Rekey()` right after the handshake: the call ends with its ctx, the session is unharmed, and a later rekey succeeds |

### SOCKS5 proxy CLI (`cmd/openvpn2socks/`)

Spins the whole daemon (Dial → netstack → SOCKS5 listener) against the same
docker server, then drives it from an in-process SOCKS5 client.

| Test | What it proves |
|---|---|
| `TestRealSOCKS5ConnectEcho` | SOCKS5 CONNECT → TCP echo at 10.8.0.1:8080 round-trip |
| `TestRealSOCKS5ConnectRefused` | CONNECT to a closed port returns REP=0x05 (mapped from "connection refused") |
| `TestRealSOCKS5AuthSuccess` | `-socks-auth alice:wonderland` accepts the matching credentials and forwards bytes |
| `TestRealSOCKS5AuthBadCreds` | Same daemon rejects mismatched password during RFC 1929 subnegotiation |
| `TestRealSOCKS5UDPAssociate` | UDP ASSOCIATE: SOCKS5-wrapped datagram → 10.8.0.1:8080 UDP echo → wrapped reply back |
| `TestRealReconnectWithIPChangeRefreshesNIC` | A reconnect that brings a different tunnel IP refreshes the gVisor NIC: a freshly dialed UDP socket binds to the new address |
| `TestRealReconnectUnderLoadKeepsStackUsable` | The session is restarted repeatedly while gVisor is saturating the tunnel; new dials keep working after every reconnect (the reconnect hook must not run on the goroutine inside `Tunnel.Write`) |

## Server configuration

Five servers share one Dockerfile (config path selected by `$OVPN_CONFIG`):

`server.conf` — mTLS + tls-crypt-v1 on UDP/1194 (the primary server used by the
core and socks5 suites):

- AEAD only: `data-ciphers AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM`
- TLS 1.3 (via `tls-min-version 1.2` default + Go client requesting 1.3)
- Topology: `subnet`, subnet `10.8.0.0/24`, gateway 10.8.0.1
- `reneg-sec 0` — automatic rekey disabled so tests control timing

`server-tlsauth.conf` — mTLS + **tls-auth** on UDP/1196 (`openvpn-tlsauth`
service): identical otherwise, but the control channel is HMAC-only with
`tls-auth … 0` (server key-direction 0) and **no** `auth` directive, so it uses
OpenVPN's SHA1 default — matching providers that omit `auth`. Exercised by
`TestRealHandshakeTLSAuth`.

`server-tlsauth-normal.conf` — the same tls-auth server on UDP/1197
(`openvpn-tlsauth-normal` service) but with `tls-auth … 1` (server
key-direction 1), so the matching client orientation is 0 / Normal. Exercised
by `TestRealTLSAuthKeyDirectionNormal` and, as the mismatch targets, by
`TestRealTLSAuthKeyDirectionMismatchFails`.

`server-tcp.conf` — the tls-crypt server on **TCP/1198** (`openvpn-tcp`
service) with `reneg-sec 5`, so the server itself starts a rekey every few
seconds. OpenVPN treats every soft TLS error as fatal on TCP but only logs it on
UDP, so rekey protocol slips show up here and nowhere else. Exercised by
`TestRealTCPServerInitiatedRekey`, `TestRealTCPBackToBackRekey` and the
`TestRealRekey*` tests for failed rekeys.

`server-tcp-27.conf` — the tls-crypt server on **TCP/1199** (`openvpn-tcp-27`
service), built on `alpine:3.25` for OpenVPN **2.7.10+**, with `reneg-sec 0` and
`hand-window 10`. Such a server ignores a client's rekey request until 10s after
the previous key exchange. Exercised by `TestRealTCPRefusedRekey`.

## PKI structure

After `make pki`, `./pki/` contains:

```
ca.crt              # ECDSA P-256, self-signed
ca.key
server.crt          # SAN: test-server, localhost, 127.0.0.1
server.key
client.crt          # CN: test-client
client.key
tlscrypt.key        # 256-byte OpenVPN static key (tls-crypt v1)
tlsauth.key         # 256-byte OpenVPN static key (tls-auth)
```

Everything is throwaway — `make clean` wipes it; `make pki` regenerates.

## Troubleshooting

**`openvpn` container exits with `Note: Cannot open TUN/TAP dev /dev/net/tun`**

The container couldn't access TUN. On macOS, restart Docker Desktop or check
that the `--device=/dev/net/tun` flag is honoured. On Linux hosts, ensure
the `tun` kernel module is loaded (`modprobe tun`).

**Handshake times out**

`make logs` and look for TLS errors. The most common cause is a mismatched
SNI: the client uses `ServerName: "test-server"`, which must match a SAN in
`server.crt` (it does, by default). If you regenerated the PKI partially,
`make clean && make pki` to start over.

**ICMP test gets no reply**

The container kernel responds to ICMP echo on its own tun IP (10.8.0.1) by
default. If your container is hardened (`sysctl net.ipv4.icmp_echo_ignore_all=1`),
the test will fail. Our Dockerfile leaves the default permissive setting.
