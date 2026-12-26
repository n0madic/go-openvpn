// SPDX-License-Identifier: MPL-2.0

//go:build integration

// Package integration_test runs the go-openvpn client against a real
// OpenVPN 2.6.x server in Docker. See test/integration/README.md for the
// orchestration flow (`make all`).
//
// These tests are intentionally NOT compiled under the default build tag —
// they require a running server reachable at 127.0.0.1:1194 and a generated
// PKI in ./pki/. Run via `make test` from this directory.
package integration_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn"
)

const (
	serverAddr        = "127.0.0.1:1194"
	tlsAuthServerAddr = "127.0.0.1:1196"
	serverSNI         = "test-server"
)

// pkiDir is the path to the PKI directory relative to this file. Resolved
// once via the test working directory.
var pkiDir = "./pki"

func loadTLSConfig(tb testing.TB) *tls.Config {
	tb.Helper()
	caBytes, err := os.ReadFile(filepath.Join(pkiDir, "ca.crt"))
	if err != nil {
		tb.Fatalf("read CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		tb.Fatal("no certs in CA file")
	}
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(pkiDir, "client.crt"),
		filepath.Join(pkiDir, "client.key"),
	)
	if err != nil {
		tb.Fatalf("load client cert: %v", err)
	}
	return &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		ServerName:   serverSNI,
		MinVersion:   tls.VersionTLS12,
	}
}

func loadTLSCrypt(tb testing.TB) []byte {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join(pkiDir, "tlscrypt.key"))
	if err != nil {
		tb.Fatalf("read tls-crypt key: %v", err)
	}
	return b
}

func loadTLSAuth(tb testing.TB) []byte {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join(pkiDir, "tlsauth.key"))
	if err != nil {
		tb.Fatalf("read tls-auth key: %v", err)
	}
	return b
}

// TestRealHandshakeTLSAuth verifies the full handshake + ICMP data path
// against a real OpenVPN server whose control channel is protected by tls-auth
// (HMAC-only; SHA1 default; server key-direction 0, client 1/Inverse) on
// UDP/1196. Proves the tls-auth wire format (swap_hmac byte order, digest-size
// HMAC key) interoperates with a real server, not just our in-process sim.
func TestRealHandshakeTLSAuth(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Network:      "udp",
		RemoteAddr:   tlsAuthServerAddr,
		TLSConfig:    loadTLSConfig(t),
		TLSAuth:      loadTLSAuth(t),
		KeyDirection: 1,
	})
	if err != nil {
		t.Fatalf("Dial (tls-auth): %v", err)
	}
	defer func() { _ = cli.Close() }()

	pr := cli.PushedOptions()
	t.Logf("tls-auth session up: local=%s gw=%s cipher=%s peer_id=%d",
		pr.LocalIP, pr.Gateway, pr.Cipher, pr.PeerID)
	if !pr.LocalIP.IsValid() {
		t.Error("no LocalIP in PUSH_REPLY")
	}
	if pr.Cipher == "" {
		t.Error("no cipher negotiated over tls-auth control channel")
	}

	if !pr.LocalIP.Is4() || !pr.Gateway.Is4() {
		t.Skipf("non-IPv4 push reply (%s → %s) — skipping ICMP", pr.LocalIP, pr.Gateway)
	}
	if !roundTripPing(t, cli.Tunnel(), pr, 1, 5*time.Second) {
		t.Fatal("no ICMP reply within 5s over tls-auth tunnel")
	}
	t.Logf("ICMP echo reply received over tls-auth tunnel from %s", pr.Gateway)
}

// TestRealHandshakeUDP verifies that the full OpenVPN 2.6 handshake completes
// against a real server: hard reset → TLS 1.3 → KEY_METHOD 2 → PUSH_REPLY,
// with EKM-derived data keys.
//
// This is the single most valuable integration test: if the handshake passes,
// every layer below the data channel has been validated against the real
// protocol implementation.
func TestRealHandshakeUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Network:    "udp",
		RemoteAddr: serverAddr,
		TLSConfig:  loadTLSConfig(t),
		TLSCryptV1: loadTLSCrypt(t),
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = cli.Close() }()

	pr := cli.PushedOptions()
	t.Logf("session up: local=%s gw=%s cipher=%s peer_id=%d mtu=%d topology=%s",
		pr.LocalIP, pr.Gateway, pr.Cipher, pr.PeerID, pr.MTU, pr.Topology)

	if !pr.LocalIP.IsValid() {
		t.Error("no LocalIP in PUSH_REPLY")
	}
	if pr.Cipher == "" {
		t.Error("no cipher negotiated")
	}
	if pr.Topology != "subnet" {
		t.Logf("topology = %q (expected 'subnet' from server config)", pr.Topology)
	}
	if pr.MTU == 0 {
		t.Log("no tun-mtu pushed — client falls back to 1500")
	}
}

// TestRealPingGateway sends an ICMP echo to the server's tunnel-side IP
// (10.8.0.1) and expects a reply. The container kernel auto-replies to ICMP
// echo on any local IP, so this exercises the full data path: client encrypts
// → server decrypts → kernel responds → server encrypts → client decrypts.
func TestRealPingGateway(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Network:    "udp",
		RemoteAddr: serverAddr,
		TLSConfig:  loadTLSConfig(t),
		TLSCryptV1: loadTLSCrypt(t),
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = cli.Close() }()

	pr := cli.PushedOptions()
	if !pr.LocalIP.Is4() || !pr.Gateway.Is4() {
		t.Skipf("non-IPv4 push reply (%s → %s) — skipping IPv4 ICMP test", pr.LocalIP, pr.Gateway)
	}
	conn := cli.Tunnel()

	if !roundTripPing(t, conn, pr, 1, 5*time.Second) {
		t.Fatal("no ICMP reply within 5s")
	}
	t.Logf("ICMP echo reply received from %s", pr.Gateway)
}

// TestRealCipherNegotiation pins each AEAD cipher in turn and verifies the
// server picks it (so client + server NCP both work).
func TestRealCipherNegotiation(t *testing.T) {
	cases := []struct {
		name    string
		ciphers []string
	}{
		{"AES-256-GCM", []string{"AES-256-GCM"}},
		{"CHACHA20-POLY1305", []string{"CHACHA20-POLY1305"}},
		{"AES-128-GCM", []string{"AES-128-GCM"}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			cli, err := openvpn.Dial(ctx, &openvpn.Config{
				Network:    "udp",
				RemoteAddr: serverAddr,
				TLSConfig:  loadTLSConfig(t),
				TLSCryptV1: loadTLSCrypt(t),
				Ciphers:    tc.ciphers,
			})
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer func() { _ = cli.Close() }()

			if got := cli.PushedOptions().Cipher; got != tc.name {
				t.Errorf("negotiated cipher = %q, want %q", got, tc.name)
			}
		})
	}
}

// TestRealExitNotify verifies that Close() emits a clean EXIT control
// message which OpenVPN logs as "received exit notification". Dials, then
// Closes, then greps the docker logs for the marker.
func TestRealExitNotify(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Network:    "udp",
		RemoteAddr: serverAddr,
		TLSConfig:  loadTLSConfig(t),
		TLSCryptV1: loadTLSCrypt(t),
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Logf("session up: %s", cli.PushedOptions().LocalIP)

	beforeClose := time.Now()
	if err := cli.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Poll docker logs for the EXIT marker. OpenVPN 2.6 logs
	// "CC-EEN exit message received by peer" when it processes the EXIT
	// control message from a client that advertised IV_PROTO_CC_EXIT_NOTIFY.
	if !waitForServerLog(t, "CC-EEN exit message received", beforeClose, 5*time.Second) {
		t.Fatal("server did not log CC-EEN exit notification within 5s of Close")
	}
}

// TestRealCustomTransport verifies the injectable-transport API end to end:
// the OpenVPN client runs over a caller-supplied transport (a plain UDP
// net.Conn wrapped with NewDatagramTransport) instead of the built-in
// dialer, and the full handshake + ICMP data path still works.
func TestRealCustomTransport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var dials int
	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Network:    "udp",
		RemoteAddr: serverAddr,
		TLSConfig:  loadTLSConfig(t),
		TLSCryptV1: loadTLSCrypt(t),
		DialTransport: func(dctx context.Context, network, addr string) (openvpn.Transport, error) {
			dials++
			var d net.Dialer
			c, err := d.DialContext(dctx, network, addr)
			if err != nil {
				return nil, err
			}
			return openvpn.NewDatagramTransport(c), nil
		},
	})
	if err != nil {
		t.Fatalf("Dial over custom transport: %v", err)
	}
	defer func() { _ = cli.Close() }()

	if dials != 1 {
		t.Errorf("DialTransport called %d times, want 1", dials)
	}

	pr := cli.PushedOptions()
	t.Logf("session up over custom transport: local=%s gw=%s cipher=%s",
		pr.LocalIP, pr.Gateway, pr.Cipher)
	if !pr.LocalIP.Is4() || !pr.Gateway.Is4() {
		t.Skipf("non-IPv4 push reply (%s → %s) — skipping ICMP check", pr.LocalIP, pr.Gateway)
	}
	if !roundTripPing(t, cli.Tunnel(), pr, 1, 5*time.Second) {
		t.Fatal("no ICMP reply within 5s over custom transport")
	}
}

// waitForServerLog polls `docker compose logs` for a marker that was emitted
// after `since`. Returns true on success, false on timeout.
func waitForServerLog(t *testing.T, marker string, since time.Time, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := exec.Command("docker", "compose", "logs", "--since",
			since.Add(-time.Second).Format(time.RFC3339), "openvpn").Output()
		if err == nil && strings.Contains(string(out), marker) {
			t.Logf("server log contains %q", marker)
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

// TestRealRekey verifies that an explicit Client.Rekey() against a real server
// completes the soft-reset flow without losing a single packet: a dense ping
// stream runs across the rekey and the switch to the new key. The server drops
// data on the new key until it has our last handshake ACK ("Key [1] not
// initialized (yet)"), so we must not use it before the server does.
func TestRealRekey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	rec := &dataKeyRecorder{}
	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Network:    "udp",
		RemoteAddr: serverAddr,
		DialTransport: func(ctx context.Context, network, addr string) (openvpn.Transport, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			rec.Transport = openvpn.NewDatagramTransport(c)
			return rec, nil
		},
		TLSConfig:  loadTLSConfig(t),
		TLSCryptV1: loadTLSCrypt(t),
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = cli.Close() }()

	pings := startPings(t, cli.Tunnel(), cli.PushedOptions())
	for kid := 1; kid <= 3; kid++ {
		time.Sleep(500 * time.Millisecond)
		if err := cli.Rekey(ctx); err != nil {
			t.Fatalf("rekey %d: %v", kid, err)
		}
		// The server starts using the new key at once here, because the old one
		// is younger than its hand-window (ssl.c, tls_select_encryption_key).
		for deadline := time.Now().Add(5 * time.Second); rec.sent[kid].Load() == 0; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("rekey %d: data never moved to the new key", kid)
			}
		}
	}
	time.Sleep(500 * time.Millisecond)
	pings.checkNoLoss()
	if n := rec.early.Load(); n > 0 {
		t.Errorf("%d data packets sent on a key the server had not used yet", n)
	}
}

// dataKeyRecorder counts the data packets a client exchanges per key-id. early
// counts those it sent after a rekey on a key the server had not used yet.
type dataKeyRecorder struct {
	openvpn.Transport
	sent, received [8]atomic.Int32
	early          atomic.Int32
}

// dataKeyID returns the key-id of a P_DATA_V2 packet.
func dataKeyID(p []byte) (kid byte, ok bool) {
	const pDataV2 = 9
	return p[0] & 7, p[0]>>3 == pDataV2
}

func (r *dataKeyRecorder) ReadPacket(ctx context.Context) ([]byte, error) {
	p, err := r.Transport.ReadPacket(ctx)
	if err == nil && len(p) > 0 {
		if kid, ok := dataKeyID(p); ok {
			r.received[kid].Add(1)
		}
	}
	return p, err
}

func (r *dataKeyRecorder) WritePacket(ctx context.Context, p []byte) error {
	if kid, ok := dataKeyID(p); ok {
		r.sent[kid].Add(1)
		if kid != 0 && r.received[kid].Load() == 0 {
			r.early.Add(1)
		}
	}
	return r.Transport.WritePacket(ctx, p)
}

// pingStream pings the gateway every 10ms and keeps track of the replies.
type pingStream struct {
	t    *testing.T
	stop chan struct{}
	done chan struct{}
	sent uint16

	mu  sync.Mutex
	got map[uint16]bool
}

func startPings(t *testing.T, conn net.Conn, pr openvpn.PushReply) *pingStream {
	t.Helper()
	s := &pingStream{t: t, stop: make(chan struct{}), done: make(chan struct{}), got: make(map[uint16]bool)}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if n >= 28 && buf[0]>>4 == 4 && buf[9] == 1 && buf[20] == 0 {
				s.mu.Lock()
				s.got[binary.BigEndian.Uint16(buf[26:28])] = true
				s.mu.Unlock()
			}
		}
	}()
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-ticker.C:
			}
			if _, err := conn.Write(buildICMPEcho(pr.LocalIP.As4(), pr.Gateway.As4(), 0xBEEF, s.sent, []byte("ping-stream"))); err != nil {
				t.Errorf("tunnel died after %d pings: %v", s.sent, err)
				return
			}
			s.sent++
		}
	}()
	return s
}

// checkNoLoss stops the stream and fails the test unless every ping was
// answered.
func (s *pingStream) checkNoLoss() {
	s.t.Helper()
	close(s.stop)
	<-s.done
	var missing []uint16
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		missing = missing[:0]
		s.mu.Lock()
		for seq := range s.sent {
			if !s.got[seq] {
				missing = append(missing, seq)
			}
		}
		s.mu.Unlock()
		if len(missing) == 0 {
			break
		}
	}
	if len(missing) > 0 {
		s.t.Errorf("%d of %d pings lost: %v", len(missing), s.sent, missing)
	} else {
		s.t.Logf("all %d pings answered", s.sent)
	}
}

// roundTripPing sends one ICMP echo and waits up to timeout for the reply.
// Returns (success, fatalError). Timeouts are NOT recorded as test errors
// so the caller can retry without failing the suite.
func roundTripPing(t *testing.T, conn interface {
	Write([]byte) (int, error)
	Read([]byte) (int, error)
}, pr openvpn.PushReply, seq uint16, timeout time.Duration) bool {
	t.Helper()
	pkt := buildICMPEcho(pr.LocalIP.As4(), pr.Gateway.As4(), 0xBEEF, seq,
		[]byte("ping-seq-"+itoa(int(seq))))
	if _, err := conn.Write(pkt); err != nil {
		t.Logf("write: %v", err)
		return false
	}
	buf := make([]byte, 1500)
	type r struct {
		n   int
		err error
	}
	rch := make(chan r, 1)
	go func() {
		n, err := conn.Read(buf)
		rch <- r{n, err}
	}()
	select {
	case res := <-rch:
		if res.err != nil {
			t.Logf("read: %v", res.err)
			return false
		}
		return res.n > 0 && buf[0]>>4 == 4 && buf[9] == 1 && buf[20] == 0
	case <-time.After(timeout):
		return false
	}
}

// buildICMPEcho assembles an IPv4 + ICMP echo request datagram.
func buildICMPEcho(src, dst [4]byte, id, seq uint16, payload []byte) []byte {
	icmpLen := 8 + len(payload)
	ipLen := 20 + icmpLen
	pkt := make([]byte, ipLen)

	pkt[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(ipLen))
	pkt[6] = 0x40 // DF flag, frag offset 0
	pkt[8] = 64   // TTL
	pkt[9] = 1    // protocol = ICMP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], inetChecksum(pkt[0:20]))

	pkt[20] = 8 // echo request
	binary.BigEndian.PutUint16(pkt[24:26], id)
	binary.BigEndian.PutUint16(pkt[26:28], seq)
	copy(pkt[28:], payload)
	binary.BigEndian.PutUint16(pkt[22:24], inetChecksum(pkt[20:]))
	return pkt
}

func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
