# go-openvpn

Pure-Go OpenVPN 2.6+ client library. User-space, no CGo, no TUN — exposes a
`net.Conn` over which IP packets flow. Designed for integration with userland
TCP/IP stacks (gVisor netstack, Tailscale-style).

## Status

| Capability | Status |
|---|---|
| UDP / TCP transport (16-bit BE length-prefix on TCP) | ✅ |
| Injectable transport (`Config.DialTransport`) — run OpenVPN over a proxy / obfuscation layer / any `net.Conn` | ✅ |
| Modern wire protocol (P_CONTROL_V1, P_ACK_V1, P_DATA_V2, hard/soft reset) | ✅ |
| tls-crypt v1 (AES-256-CTR + HMAC-SHA256 control channel encryption) | ✅ |
| tls-crypt-v2 (per-client wrapped key, P_CONTROL_HARD_RESET_CLIENT_V3) | ✅ |
| tls-auth (HMAC-SHA1/256/512 control channel, `key-direction`) | ✅ |
| Reliability layer (in-order delivery, retransmit, ACKs, MTU chunking) | ✅ |
| Inner TLS 1.2/1.3 with mTLS (crypto/tls) | ✅ |
| KEY_METHOD 2 binary exchange | ✅ |
| Username/password auth (auth-user-pass) | ✅ |
| NCP cipher negotiation via IV_CIPHERS | ✅ |
| AEAD data channel: AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305 | ✅ |
| TLS-EKM key derivation (RFC 5705, `EXPORTER-OpenVPN-datakeys`) | ✅ |
| PUSH_REQUEST / PUSH_REPLY parsing | ✅ |
| AUTH_FAILED handling | ✅ |
| Replay protection (sliding bitmap window) | ✅ |
| Rekey trigger detection (time + packet-id ceiling) | ✅ |
| **Automatic soft-reset rekey** (key-id rotation 1→7, transition window) | ✅ |
| `Client.Rekey(ctx)` for manual rekey | ✅ |
| `--explicit-exit-notify` (sends `EXIT\0` on Close so the server cleans up immediately) | ✅ |
| RESTART detection — surfaces as `*RestartError` from `Tunnel.Read/Write` | ✅ |
| `Config.AutoReconnect` — transparently re-dials on server RESTART | ✅ |
| Keepalive: sends server-negotiated `ping`, watches `ping-restart` (silence triggers `*RestartError`, AutoReconnect picks it up) | ✅ |
| `Config.DataPathProbe` (off by default) — small ICMP probes to the server find a dead tunnel that carries only QUIC, VoIP or WireGuard | ✅ |
| gVisor netstack adapter (`pkg/netstack/`) — userspace TCP/IP through the tunnel | ✅ |
| `.ovpn` profile parser (`pkg/ovpn`) — converts standard OpenVPN config files into `*openvpn.Config` | ✅ |
| Real-world tested: connects to ProtonVPN servers (AES-256-GCM, tls-crypt v1, auth-user-pass, no client cert) | ✅ |
| Local SOCKS5 proxy CLI (`cmd/openvpn2socks/`) — CONNECT + UDP ASSOCIATE, tunnel DNS, no root | ✅ |
| Non-standard `scramble` obfuscation (xormask / xorptrpos / reverse / obfuscate) — clayface/Tunnelblick xorpatch compatible | ✅ |
| Compression (comp-lzo / lz4) | ❌ intentional — modern config (`--compress` rejected) |
| Static-key mode (no TLS) | ❌ intentional — only TLS+NCP path supported |
| Legacy CBC+HMAC data channel | ❌ intentional — AEAD only |

## Usage

```go
import "github.com/n0madic/go-openvpn"

cli, err := openvpn.Dial(ctx, &openvpn.Config{
    Network:    "udp",
    RemoteAddr: "vpn.example:1194",
    TLSConfig: &tls.Config{
        RootCAs:      caPool,
        Certificates: []tls.Certificate{clientCert},
        ServerName:   "vpn.example",
    },
    TLSCryptV1: tlsCryptStaticKeyBytes,
})
if err != nil { return err }
defer cli.Close()

conn := cli.Tunnel()
// conn is a net.Conn — Read returns one IP packet, Write sends one.
```

For a runnable end-to-end demo, see `examples/ovpn-ping/main.go` — loads a
`.ovpn` profile, dials the server, and pings the pushed gateway via the
tunnel.

### Turning the tunnel into a local SOCKS5 proxy

`cmd/openvpn2socks/` is a standalone binary that dials an OpenVPN server
and exposes the tunnel as a local SOCKS5 proxy. Any app that speaks SOCKS5
— browsers, `curl --socks5-hostname`, `ssh -D`, …— can route both TCP and
UDP through the VPN. No kernel TUN device, no root.

```bash
export OVPN_USER='your-openvpn-username'
export OVPN_PASS='your-openvpn-password'
go run ./cmd/openvpn2socks/ -config ~/profile.ovpn

# In another terminal:
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

Full documentation — every flag, the DNS strategy, SOCKS5 feature matrix
(CONNECT + UDP ASSOCIATE), reconnect behaviour, verification recipes,
troubleshooting — is in
[`cmd/openvpn2socks/README.md`](cmd/openvpn2socks/README.md).

### Parsing `.ovpn` files

`pkg/ovpn` turns a standard OpenVPN profile into a ready-to-use `*openvpn.Config`:

```go
import "github.com/n0madic/go-openvpn/pkg/ovpn"

p, err := ovpn.ParseFile("vpn-profile.ovpn", &ovpn.ParseOptions{
    Username: "alice",          // used if file declares `auth-user-pass`
    Password: "s3cret",
    ServerNameOverride: "vpn-name",  // optional SNI when remote is an IP
})
if err != nil { return err }
cli, err := openvpn.Dial(ctx, p.Config)
```

Supports inline blocks (`<ca>`, `<cert>`, `<key>`, `<tls-crypt>`,
`<tls-crypt-v2>`, `<tls-auth>`) and external file references resolved relative
to the profile's directory. For untrusted profiles, set
`ParseOptions.InlineOnly` to reject every external file reference; inline
blocks and caller-supplied credentials remain supported. `key-direction`, the
`auth` digest (for tls-auth), and `setenv UV_* <value>` peer-info tokens are
honored. For tls-auth, `key-direction 0` selects Normal and `1` selects
Inverse; omission keeps the historical Inverse client default (the public
`Config` API uses `KeyDirectionSet` to tell an explicit `0` from the zero
value). Multiple `remote` lines are exposed via `p.Remotes` (`remote-random` is honored; pass
`ParseOptions.PickRemote` for custom selection). Legacy directives that conflict
with the library's policy — `comp-lzo`, `compress lz4`, `dev tap`, non-AEAD
`cipher` — return an error rather than silently going wrong; `cipher none` is
tolerated (dropped — AEAD is negotiated via NCP) and comfort directives
(`persist-key`, `nobind`, …) are accepted as no-ops.

#### Multiple remotes and failover

By default only the picked remote (the first, or the `remote-random` /
`PickRemote` choice) is dialled, and AutoReconnect keeps re-dialling that one.
To fail over across a profile's `remote` lines set `ParseOptions.AllRemotes`;
the parser then fills `Config.Endpoints` (also usable by hand: a list of
`openvpn.Endpoint{Network, RemoteAddr, ServerName}`):

```go
p, err := ovpn.ParseFile("vpn-profile.ovpn", &ovpn.ParseOptions{AllRemotes: true})
cli, err := openvpn.Dial(ctx, p.Config)   // first endpoint that completes the handshake wins
log.Println("connected via", cli.Endpoint())
```

- Endpoints are tried in order, one attempt each, with no backoff between
  them; the picked remote comes first, the rest follow in file order (shuffled
  under `remote-random`). Each remote keeps its own `udp`/`tcp` protocol, and
  every attempt dials a fresh transport (a custom `DialTransport` is called per
  attempt with that endpoint's address).
- One attempt is capped by `Config.EndpointAttemptTimeout` (default 15s with
  several endpoints), so a blackholed endpoint costs a bounded time.
- AutoReconnect starts each reconnect at the endpoint the last session used and
  rotates on failure. `ReconnectMaxAttempts` counts full rounds over the list;
  backoff applies between rounds.
- `AUTH_FAILED` is terminal: the other endpoints are not tried with the same
  credentials. Any other failure, including a TLS certificate verification
  error, just moves on to the next endpoint (logged, and kept in the returned
  error); every attempt verifies the server certificate on its own.
- Server identity follows the profile: a `verify-x509-name` or
  `ServerNameOverride` is shared by all remotes, otherwise each hostname remote
  is verified against its own hostname. A mix of hostname and IP-literal
  remotes without an explicit name is rejected with `ErrNoServerIdentity`.

#### Parsing untrusted profiles

By default the parser is permissive and trusts the profile: it follows file
references (including `auth-user-pass <file>`) and warns about, rather than
fails on, directives it does not implement. Services that accept profiles from
users can tighten both, independently:

- `ParseOptions.InlineOnly` rejects every external file reference (`ca`,
  `cert`, `key`, `tls-auth`, `tls-crypt`, `auth-user-pass <file>`; any path
  form), so a profile cannot make the process read host files or turn a local
  credentials file into login data sent to the profile's server. Inline blocks
  and the caller's `Username`/`Password` keep working.
- `ParseOptions.StrictDirectives` turns the "ignored" warnings into errors of
  the form `line N (directive): not supported in strict mode: ...`, so a
  profile cannot silently run with different routing, TLS or transport
  semantics than it declares. Directives fall into four classes (the
  `handleDirective` switch in `pkg/ovpn/parse.go` is the authoritative list):
  - *implemented*: honored (`remote`, `proto`, `cipher`, `ca`/`cert`/`key`,
    `tls-auth`/`tls-crypt`, `key-direction`, `verify-x509-name`, `reneg-sec`,
    `setenv UV_*`, `dev tun`, ...);
  - *safe no-ops*, accepted in both modes: `client`, `tls-client`, `pull`,
    `persist-key`, `persist-tun`, `script-security`, `mute`,
    `mute-replay-warnings`, `verb`, `auth-nocache`, `nobind`,
    `explicit-exit-notify`;
  - *not implemented*, a warning by default and an error in strict mode:
    client-side routing and redirect options (`route`, `redirect-gateway`,
    `nopull`), socket binding (`local`, `lport`, `rport`), `tls-cipher`,
    byte/packet renegotiation, client-side keepalive/timing and `topology`
    overrides (the server's PUSH_REPLY decides), and similar;
  - *unknown*, including unknown `<inline>` blocks and `<connection>`: ignored
    with a warning by default, an error in strict mode.

  Directives the library's policy forbids (`comp-lzo`, `compress`, `dev tap`,
  static-key `<secret>` blocks, non-AEAD `cipher`) fail in both modes. Strict
  mode is deliberately narrow: ordinary provider profiles that carry options
  such as `resolv-retry` or `keepalive` need the default mode.

### Userspace TCP/IP via gVisor netstack

`pkg/netstack/` exposes the tunnel `net.Conn` as a userspace gVisor TCP/IP
stack — useful when integrating into wireguard-style tools where a kernel `tun`
interface is not available.

```go
import "github.com/n0madic/go-openvpn/pkg/netstack"

cli, _ := openvpn.Dial(ctx, cfg)
defer cli.Close()

ns, _ := netstack.New(cli)
defer ns.Close()

httpClient := &http.Client{Transport: &http.Transport{DialContext: ns.DialContext}}
resp, _ := httpClient.Get("http://10.8.0.1:8080/")
```

`pkg/netstack` is a thin adapter over
[`github.com/n0madic/go-tun2net`](https://github.com/n0madic/go-tun2net) (the
userspace gVisor stack); it lives in its own Go module so the core library does
not pull gVisor into its dependency graph. A runnable CLI demo is at
`examples/netstack-http/`.

### Custom transport (proxy chaining, obfuscation)

By default the library dials the underlying UDP/TCP socket itself. Set
`Config.DialTransport` to run OpenVPN over a transport you control instead —
a proxy tunnel, an obfuscation layer, or any pre-established `net.Conn`:

```go
import (
    "golang.org/x/net/proxy"
    "github.com/n0madic/go-openvpn"
)

dialer, _ := proxy.SOCKS5("tcp", "127.0.0.1:9050", nil, proxy.Direct)

cli, err := openvpn.Dial(ctx, &openvpn.Config{
    Network:    "tcp",
    RemoteAddr: "vpn.example:443",
    TLSConfig:  tlsCfg,
    TLSCryptV1: tlsCryptStaticKeyBytes,
    DialTransport: func(ctx context.Context, network, addr string) (openvpn.Transport, error) {
        c, err := dialer.Dial("tcp", addr) // OpenVPN-over-SOCKS5
        if err != nil { return nil, err }
        return openvpn.NewStreamTransport(c), nil
    },
})
```

`NewStreamTransport` frames packets for a stream `net.Conn` (the OpenVPN
`proto tcp` 16-bit length prefix); `NewDatagramTransport` wraps a datagram
`net.Conn` (one read = one packet). The factory is called once per
(re)connect — it **must return a fresh connection each call** so
`AutoReconnect` can replace a dead transport. `Network`/`RemoteAddr` are
passed through as hints and may be left empty.

### Non-standard `scramble` obfuscation (xorpatch)

Community OpenVPN forks (Tunnelblick, clayface/openvpn_xorpatch, OPNsense)
ship a `scramble <mode> [secret]` directive that XORs / permutes every
wire packet — including the very first hard-reset — for DPI evasion.
All four modes are supported and bit-for-bit compatible with the
canonical patch:

```go
cli, err := openvpn.Dial(ctx, &openvpn.Config{
    Network: "udp", RemoteAddr: "vpn.example:1194",
    TLSConfig: tlsCfg, TLSCryptV1: tlsCryptStaticKeyBytes,
    Scramble: &openvpn.ScrambleConfig{
        Mode: openvpn.ScrambleObfuscate,
        Key:  []byte("mysecret"),
    },
})
```

`pkg/ovpn` reads the directive directly from a `.ovpn` profile — no
extra wiring is needed. Modes `xormask` and `obfuscate` require a
shared secret; `xorptrpos` and `reverse` take no key. The transform
sits below the OpenVPN protocol, composes with `DialTransport` (it
wraps whatever the factory returns), and survives `AutoReconnect`.

## Architecture

```
        USER (Read/Write IP packets)
              ▲
        ┌─────┴──────┐
        │ *tunnel    │  net.Conn — datagram-oriented
        └─────┬──────┘
        ┌─────┴────────────────────────────────────┐
        │ internal/session.Session                 │  orchestrator
        │ ┌─────────────┐    ┌─────────────────┐   │
        │ │ data.Slot   │    │ control.Run /   │   │
        │ │ AEAD seal/  │    │ tls.Conn +      │   │
        │ │ open        │    │ KEY_METHOD 2 +  │   │
        │ │             │    │ TLS-EKM         │   │
        │ └──────┬──────┘    └────────┬────────┘   │
        └────────┼────────────────────┼────────────┘
                 │ P_DATA_V2          │ P_CONTROL_V1
                 ▼                    ▼
              ┌────────────────────────────┐
              │ internal/reliable.Layer    │  retransmit, ack, in-order
              └────────────┬───────────────┘
                           ▼
              ┌────────────────────────────┐
              │ internal/tlscrypt.Wrapper  │  AES-256-CTR + HMAC-SHA256
              └────────────┬───────────────┘
                           ▼
              ┌────────────────────────────┐
              │ internal/transport         │  UDP / TCP-framed
              └────────────────────────────┘
```

## Testing

```bash
go test ./... -race
```

This covers only the root module. The repository holds four Go modules
(`.`, `pkg/netstack`, `cmd/openvpn2socks`, `examples/netstack-http`); run the
same command from inside each of the others to cover them too.

### Continuous integration

`.github/workflows/ci.yml` runs on every pull request and push to `master`.
One job covers each of the four modules (gofmt, `go vet`, `go build`,
`go test -race`) using the Go version from that module's `go.mod`; a second
job brings up the Docker servers from `test/integration/` (see below), runs the
integration suites, dumps the server logs on failure, and always removes the
containers.

### Unit / simulated E2E (always run)

All layers ship with golden-vector unit tests plus full E2E integration
tests that pair the real client against a custom in-process server simulator
through `transport.MemoryPair`. The session_test exercises:

- AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305 (NCP)
- tls-crypt v1 and tls-crypt-v2 paths
- AUTH_FAILED handling
- Full handshake → AEAD echo round-trip
- ≥6 second loss/reorder soak (10% loss, 50% reorder) on the reliability layer
- One soft-reset rekey cycle with echo before/after
- Three consecutive rekey cycles (key-id rotation 0→1→2→3) with echo through each
- Rekeys under a continuous packet stream without a single lost packet

### Real-server interop (Docker, `test/integration/`)

```bash
cd test/integration
make all   # pki + up + wait + test + down
```

Brings up actual OpenVPN 2.6.x servers in Docker (pinned to `alpine:3.23`), plus
one on 2.7.x for its rekey refusal, and runs the client against them. Tests
cover: handshake, ICMP echo through the data channel, NCP cipher pinning for all
three AEAD variants, client- and server-initiated rekeys without packet loss,
explicit-exit-notify (`Close()` triggers the server's
`CC-EEN exit message received` marker). The userspace TCP/IP path
(socat echo on `10.8.0.1:8080` through the tunnel) is exercised end-to-end by
the `cmd/openvpn2socks` SOCKS5 integration tests; the gVisor stack itself is
tested upstream in `go-tun2net`.

Implementing this against the real binary surfaced and fixed five protocol
quirks that the simulator alone could not catch:

1. Static-key PEM header — OpenVPN emits `Static key V1` (lowercase 'k')
2. tls-crypt SIV: HMAC tag is BOTH the authenticator AND the AES-CTR IV
3. tls-crypt packet-id is 8 bytes (uint32 counter + uint32 net_time), not 4
4. KEY_METHOD 2 always carries username/password fields (empty when unused)
5. AEAD data packets place the tag BEFORE the ciphertext, not at the end

## License

Licensed under the **Mozilla Public License 2.0** (`MPL-2.0`) — see
[`LICENSE`](LICENSE) for the full text. This applies to all modules in this
repository.

Practical implications:

- **File-level copyleft.** If you modify a file from this repository and
  distribute the result, the modified files must be made available under
  MPL-2.0. Code you add in your own separate files can use any license, so
  the library can be embedded in proprietary or differently-licensed
  projects (including other MPL-2.0, Apache-2.0, MIT, and GPL projects).
- **No network clause.** Running the code as part of a network service does
  not by itself require you to publish source.
- **Patent grant.** Contributors grant a patent license for their
  contributions (section 2.1).
- **No warranty.** The software is provided "AS IS"; the authors are not
  liable for any damages arising from its use (sections 5–6).
- **Source files carry an SPDX header** (`MPL-2.0`) so license scanners and
  downstream packagers can identify the terms without reading file-by-file.

Versions of this project obtained before the switch to MPL-2.0 remain
available under the AGPL-3.0-or-later terms they were distributed with.
