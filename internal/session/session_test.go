// SPDX-License-Identifier: MPL-2.0

package session_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/n0madic/go-openvpn/internal/control"
	"github.com/n0madic/go-openvpn/internal/data"
	"github.com/n0madic/go-openvpn/internal/proto"
	"github.com/n0madic/go-openvpn/internal/reliable"
	"github.com/n0madic/go-openvpn/internal/session"
	"github.com/n0madic/go-openvpn/internal/tlsauth"
	"github.com/n0madic/go-openvpn/internal/tlscrypt"
	"github.com/n0madic/go-openvpn/internal/transport"
)

// controlWrap is the minimal control-channel wrapper surface the server
// simulator needs. Both *tlscrypt.Wrapper and *tlsauth.Authenticator satisfy
// it, so the same simulator drives tls-crypt and tls-auth handshakes.
type controlWrap interface {
	Wrap(opcodeKID byte, sessionID uint64, plaintext []byte) []byte
	Unwrap(pkt []byte) (opcodeKID byte, sessionID uint64, packetID uint32, plaintext []byte, err error)
}

// TestFirstPingAES256GCM verifies that a client opens a session
// against a self-built server simulator, sends an IP packet through Tunnel,
// and reads back the echoed packet — exercising every layer end-to-end.
func TestFirstPingAES256GCM(t *testing.T) { runPingWithCipher(t, "AES-256-GCM") }

// TestFirstPingChaCha20 verifies that the server forces a
// non-default cipher via PUSH_REPLY (after the client has advertised it in
// IV_CIPHERS) and the same echo round-trip succeeds — proving NCP works.
func TestFirstPingChaCha20(t *testing.T) { runPingWithCipher(t, "CHACHA20-POLY1305") }

// TestFirstPingAES128GCM exercises the smaller-key AEAD variant.
func TestFirstPingAES128GCM(t *testing.T) { runPingWithCipher(t, "AES-128-GCM") }

// TestDialWithTransportNoNetworkHint verifies that DialWithTransport works
// when Network and RemoteAddr are empty. That is the injected-transport
// case: those fields are only hints to a caller-supplied TransportDialer and
// the session never dials a socket itself, so validateConfig must not
// require them.
func TestDialWithTransportNoNetworkHint(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	var staticKey [tlscrypt.StaticKeyLen]byte
	if _, err := rand.Read(staticKey[:]); err != nil {
		t.Fatal(err)
	}
	serverWrap, err := tlscrypt.New(staticKey, tlscrypt.DirectionNormal)
	if err != nil {
		t.Fatal(err)
	}

	cTr, sTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)

	const peerID = uint32(7)
	go func() {
		_ = runServerWithDataEcho(ctx, sTr, serverWrap, cert, peerID, "AES-256-GCM", t)
	}()

	// Network and RemoteAddr deliberately left empty.
	sess, err := session.DialWithTransport(ctx, session.Config{
		TLSConfig:  &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS13},
		TLSCryptV1: staticKey[:],
		Ciphers:    []string{"AES-256-GCM"},
	}, cTr)
	if err != nil {
		t.Fatalf("DialWithTransport with empty Network/RemoteAddr: %v", err)
	}
	defer func() { _ = sess.Close() }()

	payload := []byte("ping over injected transport")
	if _, err := sess.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 1500)
	done := make(chan error, 1)
	go func() {
		n, err := sess.Read(buf)
		if err == nil && !bytes.Equal(buf[:n], payload) {
			err = fmt.Errorf("echo mismatch: got %q", buf[:n])
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("read timed out")
	}
}

// TestServerRESTART verifies that when the server sends a RESTART control
// message after handshake, the client surfaces it as openvpn.RestartError
// from Read/Write.
func TestServerRESTART(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	var staticKey [tlscrypt.StaticKeyLen]byte
	_, _ = rand.Read(staticKey[:])
	serverWrap, _ := tlscrypt.New(staticKey, tlscrypt.DirectionNormal)

	cTr, sTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)

	go func() {
		_ = runServerWithRESTART(ctx, sTr, serverWrap, cert, t)
	}()

	sess, err := session.DialWithTransport(ctx, session.Config{
		Network:    "memory",
		RemoteAddr: "memB",
		TLSConfig:  &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS13},
		TLSCryptV1: staticKey[:],
		Ciphers:    []string{"AES-256-GCM"},
	}, cTr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// Wait for the simulator to send RESTART; Read should unblock with
	// the typed error.
	buf := make([]byte, 1500)
	rch := make(chan error, 1)
	go func() {
		_, err := sess.Read(buf)
		rch <- err
	}()

	select {
	case err := <-rch:
		var re *session.RestartError
		if !errors.As(err, &re) {
			t.Fatalf("got %v, want *RestartError", err)
		}
		if re.Reason != "server-initiated reboot" {
			t.Errorf("Reason = %q, want %q", re.Reason, "server-initiated reboot")
		}
		if re.Delay != 30*time.Second {
			t.Errorf("Delay = %s, want 30s", re.Delay)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Read did not return RestartError within 10s")
	}
}

// TestExitNotifySent verifies that Client.Close() sends "EXIT\0" over the
// TLS control channel.
func TestExitNotifySent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	var staticKey [tlscrypt.StaticKeyLen]byte
	_, _ = rand.Read(staticKey[:])
	serverWrap, _ := tlscrypt.New(staticKey, tlscrypt.DirectionNormal)

	cTr, sTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)

	gotExit := make(chan string, 1)
	go func() {
		_ = runServerCapturingExit(ctx, sTr, serverWrap, cert, gotExit, t)
	}()

	sess, err := session.DialWithTransport(ctx, session.Config{
		Network:    "memory",
		RemoteAddr: "memB",
		TLSConfig:  &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS13},
		TLSCryptV1: staticKey[:],
		Ciphers:    []string{"AES-256-GCM"},
	}, cTr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}

	// Brief wait for the server simulator to be ready post-handshake.
	time.Sleep(100 * time.Millisecond)

	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case got := <-gotExit:
		if got != "EXIT" {
			t.Errorf("server saw %q, want EXIT", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not receive EXIT within 5s")
	}
}

// TestFirstPingTLSCryptV2 verifies that a client uses a
// tls-crypt-v2 client bundle (Kc + WKc) instead of a raw static key.
// The server unwraps WKc with its master key to recover Kc, then proceeds
// with normal v1-style wrap/unwrap using Kc.
func TestFirstPingTLSCryptV2(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	// Server master keys + a fresh Kc + minimal metadata (timestamp type).
	var ka, ke [32]byte
	_, _ = rand.Read(ka[:])
	_, _ = rand.Read(ke[:])
	var kc [tlscrypt.StaticKeyLen]byte
	_, _ = rand.Read(kc[:])
	wkc, err := tlscrypt.WrapWKc(kc, []byte{0x01, 0, 0, 0, 0, 0, 0, 0, 1}, ka, ke)
	if err != nil {
		t.Fatal(err)
	}
	bundle := tlscrypt.EncodeClientBundleV2(kc, wkc)

	cTr, sTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)
	const peerID = uint32(7)
	const cipher = "AES-256-GCM"

	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- runServerWithTLSCryptV2(ctx, sTr, ka, ke, cert, peerID, cipher, t)
	}()

	cfg := session.Config{
		Network:    "memory",
		RemoteAddr: "memB",
		TLSConfig: &tls.Config{
			ServerName: "localhost",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS13,
		},
		TLSCryptV2: bundle,
		Ciphers:    []string{cipher},
	}
	sess, err := session.DialWithTransport(ctx, cfg, cTr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = sess.Close() }()

	payload := []byte("v2 echo!")
	if _, err := sess.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	rch := make(chan []byte, 1)
	go func() {
		n, _ := sess.Read(buf)
		rch <- buf[:n]
	}()
	select {
	case got := <-rch:
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch: %q vs %q", got, payload)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("echo timeout")
	}
	_ = sess.Close()
	select {
	case <-serverErrCh:
	case <-time.After(2 * time.Second):
	}
}

func runPingWithCipher(t *testing.T, cipher string) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	// Shared tls-crypt key (raw 256B for simplicity).
	var staticKey [tlscrypt.StaticKeyLen]byte
	if _, err := rand.Read(staticKey[:]); err != nil {
		t.Fatal(err)
	}
	serverWrap, err := tlscrypt.New(staticKey, tlscrypt.DirectionNormal)
	if err != nil {
		t.Fatal(err)
	}

	// Memory transport pair. Client takes cTr; server simulator takes sTr.
	cTr, sTr := transport.MemoryPair()

	cert, pool := genSelfSignedCert(t)

	// Server simulator: full handshake + AEAD echo loop.
	const peerID = uint32(42)
	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- runServerWithDataEcho(ctx, sTr, serverWrap, cert, peerID, cipher, t)
	}()

	// Client session — advertise all three ciphers in priority order; server
	// picks the one we asked it to test.
	cfg := session.Config{
		Network:    "memory", // ignored when using DialWithTransport
		RemoteAddr: "memB",
		TLSConfig: &tls.Config{
			ServerName: "localhost",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS13,
		},
		TLSCryptV1: staticKey[:],
		Ciphers:    []string{"AES-256-GCM", "CHACHA20-POLY1305", "AES-128-GCM"},
	}
	sess, err := session.DialWithTransport(ctx, cfg, cTr)
	if err != nil {
		t.Fatalf("client Dial: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// Send an "IP packet" (test payload).
	payload := []byte("ICMP echo request")
	if _, err := sess.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}

	// Receive the echoed packet.
	buf := make([]byte, 1500)
	readDone := make(chan struct {
		n   int
		err error
	}, 1)
	go func() {
		n, err := sess.Read(buf)
		readDone <- struct {
			n   int
			err error
		}{n, err}
	}()

	select {
	case r := <-readDone:
		if r.err != nil {
			t.Fatalf("Read: %v", r.err)
		}
		if !bytes.Equal(buf[:r.n], payload) {
			t.Fatalf("got %q, want %q", buf[:r.n], payload)
		}
	case <-ctx.Done():
		t.Fatal("read timed out")
	}

	// Verify PushReply was parsed.
	pr := sess.PushReply()
	if pr.PeerID != peerID {
		t.Errorf("PeerID = %d, want %d", pr.PeerID, peerID)
	}
	if pr.Cipher != cipher {
		t.Errorf("Cipher = %q, want %q", pr.Cipher, cipher)
	}

	_ = sess.Close()

	// Give server a moment to wrap up.
	select {
	case err := <-serverErrCh:
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, transport.ErrClosed) {
			t.Logf("server returned: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Log("server goroutine still running on test exit")
	}
}

// TestTLSAuthHandshake drives a full handshake + data echo over a tls-auth
// (HMAC-only) control channel, proving client(Inverse) ↔ server(Normal)
// interop through the session orchestrator — the analogue of runPingWithCipher
// for tls-crypt.
func TestTLSAuthHandshake(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	var staticKey [tlscrypt.StaticKeyLen]byte
	if _, err := rand.Read(staticKey[:]); err != nil {
		t.Fatal(err)
	}
	// The server uses the Normal orientation; the client (Inverse) is what
	// session.Config produces from a tls-auth key (key-direction 1).
	serverAuth, err := tlsauth.New(staticKey, tlscrypt.DirectionNormal, "SHA1")
	if err != nil {
		t.Fatal(err)
	}

	cTr, sTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)

	const peerID = uint32(99)
	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- runServerWithDataEcho(ctx, sTr, serverAuth, cert, peerID, "AES-256-GCM", t)
	}()

	cfg := session.Config{
		Network:    "memory",
		RemoteAddr: "memB",
		TLSConfig: &tls.Config{
			ServerName: "localhost",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS13,
		},
		TLSAuth:      staticKey[:],
		KeyDirection: 1,
		Ciphers:      []string{"AES-256-GCM"},
	}
	sess, err := session.DialWithTransport(ctx, cfg, cTr)
	if err != nil {
		t.Fatalf("client Dial (tls-auth): %v", err)
	}
	defer func() { _ = sess.Close() }()

	payload := []byte("tls-auth echo")
	if _, err := sess.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 1500)
	done := make(chan error, 1)
	go func() {
		n, err := sess.Read(buf)
		if err == nil && !bytes.Equal(buf[:n], payload) {
			err = fmt.Errorf("echo mismatch: got %q", buf[:n])
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("read timed out")
	}

	if pr := sess.PushReply(); pr.PeerID != peerID {
		t.Errorf("PeerID = %d, want %d", pr.PeerID, peerID)
	}

	_ = sess.Close()
	select {
	case err := <-serverErrCh:
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, transport.ErrClosed) {
			t.Logf("server returned: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Log("server goroutine still running on test exit")
	}
}

// runServerWithDataEcho runs a one-shot server that completes the handshake
// then echoes back every P_DATA_V2 packet (after AEAD round-trip). A single
// reader goroutine owns the transport and demuxes control/data; outbound
// control goes through a writer goroutine; data outbound is synchronous from
// the echo path.
func runServerWithDataEcho(
	ctx context.Context,
	tr transport.PacketConn,
	wrap controlWrap,
	cert tls.Certificate,
	peerID uint32,
	cipher string,
	t *testing.T,
) error {
	t.Helper()

	layer := reliable.New(reliable.Config{LocalSessionID: 0x5E5E5E5E5E5E5E5E})

	// Active data slot is set after handshake; until then data packets are
	// dropped (they shouldn't arrive that early anyway).
	var slotMu sync.Mutex
	var activeSlot *data.Slot
	getSlot := func() *data.Slot {
		slotMu.Lock()
		defer slotMu.Unlock()
		return activeSlot
	}

	pumpCtx, pumpCancel := context.WithCancel(ctx)
	defer pumpCancel()

	// Reader: demuxes control vs data.
	go func() {
		for {
			pkt, err := tr.ReadPacket(pumpCtx)
			if err != nil {
				return
			}
			if len(pkt) < 1 {
				continue
			}
			opcode, _ := proto.UnpackOpcodeKID(pkt[0])
			if opcode.IsData() {
				slot := getSlot()
				if slot == nil {
					continue
				}
				plain, err := slot.Open(pkt)
				if err != nil {
					t.Logf("server open: %v", err)
					continue
				}
				echo, err := slot.Seal(plain)
				if err != nil {
					t.Logf("server seal: %v", err)
					continue
				}
				if err := tr.WritePacket(pumpCtx, echo); err != nil {
					return
				}
				continue
			}
			// Control: unwrap, parse, feed reliability.
			opcodeKID, sid, _, plain, err := wrap.Unwrap(pkt)
			if err != nil {
				continue
			}
			_, kid := proto.UnpackOpcodeKID(opcodeKID)
			in := reliable.InPacket{Opcode: opcode, KeyID: kid, SessionID: sid}
			if opcode == proto.PAckV1 {
				ap, err := proto.ParseAckPayload(plain)
				if err != nil {
					continue
				}
				in.Ack = ap
			} else {
				cp, err := proto.ParseControlPayload(plain)
				if err != nil {
					continue
				}
				in.Payload = cp
			}
			_ = layer.HandleInbound(in)
		}
	}()

	// Writer: drains reliable.Outbound → wrap → transport.
	go func() {
		for {
			select {
			case <-pumpCtx.Done():
				return
			case out, ok := <-layer.Outbound():
				if !ok {
					return
				}
				var body []byte
				var err error
				if out.IsAck() {
					body, err = proto.MarshalAckPayload(out.Ack)
				} else {
					body, err = proto.MarshalControlPayload(out.Payload)
				}
				if err != nil {
					return
				}
				opcodeKID := proto.PackOpcodeKID(out.Opcode, out.KeyID)
				wrapped := wrap.Wrap(opcodeKID, out.SessionID, body)
				if err := tr.WritePacket(pumpCtx, wrapped); err != nil {
					return
				}
			}
		}
	}()

	// Ticker.
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-pumpCtx.Done():
				return
			case <-ticker.C:
				if err := layer.Tick(); err != nil {
					return
				}
			}
		}
	}()

	if err := layer.SendHardReset(proto.PControlHardResetServerV2); err != nil {
		return err
	}

	adapter := reliable.NewAdapter(layer, tr.LocalAddr(), tr.RemoteAddr())
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	tlsConn := tls.Server(adapter, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return err
	}
	defer func() { _ = tlsConn.Close() }()

	if _, err := control.ReadKeyMethod2(tlsConn, false, false); err != nil {
		return err
	}

	serverKM := proto.KeyMethod2{
		IsServer: true,
		Options:  "V4,dev-type tun,link-mtu 1559,tun-mtu 1500,proto UDPv4,cipher " + cipher + ",auth SHA256,keysize 256,key-method 2,tls-server",
		PeerInfo: "IV_VER=2.6.0\n",
	}
	_, _ = rand.Read(serverKM.Random1[:])
	_, _ = rand.Read(serverKM.Random2[:])
	serverKMBytes, _ := proto.MarshalKeyMethod2(serverKM)
	if _, err := tlsConn.Write(serverKMBytes); err != nil {
		return err
	}

	msg, err := control.ReadControlMessage(tlsConn)
	if err != nil {
		return err
	}
	if msg != "PUSH_REQUEST" {
		return errors.New("expected PUSH_REQUEST, got: " + msg)
	}
	pushReply := "PUSH_REPLY,ifconfig 10.8.0.6 255.255.255.0,topology subnet,peer-id " + itoa(peerID) +
		",cipher " + cipher + ",tun-mtu 1500,ping 10,ping-restart 60"

	// Derive EKM keys and build server-side data slot (mirror of client).
	cs := tlsConn.ConnectionState()
	mat, err := cs.ExportKeyingMaterial(control.ExportLabel, nil, control.DataKeyMaterialLen)
	if err != nil {
		return err
	}
	keyLen := 32 // AES-256-GCM
	if cipher == "AES-128-GCM" {
		keyLen = 16
	}
	// Client uses: Send=c2s, Recv=s2c. Server uses opposite.
	serverSlot, err := data.NewSlot(data.SlotConfig{
		KeyID:   0,
		PeerID:  peerID,
		Cipher:  cipher,
		SendKey: mat[128 : 128+keyLen], // s2c (server outbound)
		SendIV:  [data.ImplicitIVLen]byte(mat[192 : 192+data.ImplicitIVLen]),
		RecvKey: mat[0:keyLen], // c2s (server inbound)
		RecvIV:  [data.ImplicitIVLen]byte(mat[64 : 64+data.ImplicitIVLen]),
	})
	if err != nil {
		return err
	}
	// Install the slot before PUSH_REPLY: the client may send data as soon as
	// it gets the reply, and the reader drops data that has no slot yet.
	slotMu.Lock()
	activeSlot = serverSlot
	slotMu.Unlock()
	if err := control.WriteControlMessage(tlsConn, pushReply); err != nil {
		return err
	}

	// Block until ctx is done; reader/writer/ticker goroutines do all work.
	<-ctx.Done()
	return ctx.Err()
}

// itoa is the minimal stand-in for strconv.Itoa, kept inline to avoid an
// extra import for the single use.
func itoa(u uint32) string {
	if u == 0 {
		return "0"
	}
	var b [11]byte
	i := len(b)
	for u > 0 {
		i--
		b[i] = byte('0' + u%10)
		u /= 10
	}
	return string(b[i:])
}

// runServerWithTLSCryptV2 is the v2 variant: the first packet is
// HARD_RESET_CLIENT_V3 with a WKc trailer; we unwrap it with master keys to
// recover Kc, build a v1-style wrapper, then proceed exactly like
// runServerWithDataEcho.
func runServerWithTLSCryptV2(
	ctx context.Context,
	tr transport.PacketConn,
	ka, ke [32]byte,
	cert tls.Certificate,
	peerID uint32,
	cipher string,
	t *testing.T,
) error {
	t.Helper()

	// Block on the first packet — it must be HARD_RESET_CLIENT_V3 with WKc.
	first, err := tr.ReadPacket(ctx)
	if err != nil {
		return err
	}
	if len(first) < 2 {
		return errors.New("server v2: first packet too short")
	}
	op, _ := proto.UnpackOpcodeKID(first[0])
	if op != proto.PControlHardResetClientV3 {
		return fmt.Errorf("server v2: expected HARD_RESET_CLIENT_V3, got %s", op)
	}
	wkcLen := int(uint16(first[len(first)-2])<<8 | uint16(first[len(first)-1]))
	if wkcLen > len(first) || wkcLen < tlscrypt.V2MinWKcLen {
		return fmt.Errorf("server v2: bad WKc length %d in packet of %d bytes", wkcLen, len(first))
	}
	wkc := first[len(first)-wkcLen:]
	innerPkt := first[:len(first)-wkcLen]

	kc, _, err := tlscrypt.UnwrapWKc(wkc, ka, ke)
	if err != nil {
		return fmt.Errorf("server v2: unwrap WKc: %w", err)
	}
	wrap, err := tlscrypt.New(kc, tlscrypt.DirectionNormal)
	if err != nil {
		return err
	}

	// Unwrap the inner packet and stash it for the reader goroutine to
	// process — we synthesise it back into the read pipeline below.
	opcodeKID, sid, _, plain, err := wrap.Unwrap(innerPkt)
	if err != nil {
		return fmt.Errorf("server v2: unwrap inner: %w", err)
	}

	layer := reliable.New(reliable.Config{LocalSessionID: 0xABCDEF0123456789})

	// Feed the bootstrap packet to the reliability layer manually before
	// starting the goroutines (so subsequent acks/handshake can flow).
	op2, kid := proto.UnpackOpcodeKID(opcodeKID)
	cp, err := proto.ParseControlPayload(plain)
	if err != nil {
		return fmt.Errorf("server v2: parse bootstrap payload: %w", err)
	}
	_ = layer.HandleInbound(reliable.InPacket{
		Opcode: op2, KeyID: kid, SessionID: sid, Payload: cp,
	})

	// Now identical to v1 path.
	return continueServerSim(ctx, layer, tr, wrap, cert, peerID, cipher, t)
}

// continueServerSim factors the post-bootstrap server logic shared between
// the v1 and v2 paths. It owns the transport from this point forward.
func continueServerSim(
	ctx context.Context,
	layer *reliable.Layer,
	tr transport.PacketConn,
	wrap controlWrap,
	cert tls.Certificate,
	peerID uint32,
	cipher string,
	t *testing.T,
) error {
	t.Helper()
	var slotMu sync.Mutex
	var activeSlot *data.Slot
	getSlot := func() *data.Slot { slotMu.Lock(); defer slotMu.Unlock(); return activeSlot }

	pumpCtx, pumpCancel := context.WithCancel(ctx)
	defer pumpCancel()

	go func() {
		for {
			pkt, err := tr.ReadPacket(pumpCtx)
			if err != nil {
				return
			}
			if len(pkt) < 1 {
				continue
			}
			opcode, _ := proto.UnpackOpcodeKID(pkt[0])
			if opcode.IsData() {
				slot := getSlot()
				if slot == nil {
					continue
				}
				plain, err := slot.Open(pkt)
				if err != nil {
					continue
				}
				echo, err := slot.Seal(plain)
				if err != nil {
					return
				}
				_ = tr.WritePacket(pumpCtx, echo)
				continue
			}
			opcodeKID, sid, _, plain, err := wrap.Unwrap(pkt)
			if err != nil {
				continue
			}
			_, kid := proto.UnpackOpcodeKID(opcodeKID)
			in := reliable.InPacket{Opcode: opcode, KeyID: kid, SessionID: sid}
			if opcode == proto.PAckV1 {
				ap, err := proto.ParseAckPayload(plain)
				if err != nil {
					continue
				}
				in.Ack = ap
			} else {
				cp, err := proto.ParseControlPayload(plain)
				if err != nil {
					continue
				}
				in.Payload = cp
			}
			_ = layer.HandleInbound(in)
		}
	}()

	go func() {
		for {
			select {
			case <-pumpCtx.Done():
				return
			case out, ok := <-layer.Outbound():
				if !ok {
					return
				}
				var body []byte
				var err error
				if out.IsAck() {
					body, err = proto.MarshalAckPayload(out.Ack)
				} else {
					body, err = proto.MarshalControlPayload(out.Payload)
				}
				if err != nil {
					return
				}
				opcodeKID := proto.PackOpcodeKID(out.Opcode, out.KeyID)
				wrapped := wrap.Wrap(opcodeKID, out.SessionID, body)
				if err := tr.WritePacket(pumpCtx, wrapped); err != nil {
					return
				}
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-pumpCtx.Done():
				return
			case <-ticker.C:
				if err := layer.Tick(); err != nil {
					return
				}
			}
		}
	}()

	if err := layer.SendHardReset(proto.PControlHardResetServerV2); err != nil {
		return err
	}

	adapter := reliable.NewAdapter(layer, tr.LocalAddr(), tr.RemoteAddr())
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	tlsConn := tls.Server(adapter, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return err
	}
	defer func() { _ = tlsConn.Close() }()

	if _, err := control.ReadKeyMethod2(tlsConn, false, false); err != nil {
		return err
	}
	serverKM := proto.KeyMethod2{
		IsServer: true,
		Options:  "V4,dev-type tun,link-mtu 1559,tun-mtu 1500,proto UDPv4,cipher " + cipher + ",auth SHA256,keysize 256,key-method 2,tls-server",
		PeerInfo: "IV_VER=2.6.0\n",
	}
	_, _ = rand.Read(serverKM.Random1[:])
	_, _ = rand.Read(serverKM.Random2[:])
	skBytes, _ := proto.MarshalKeyMethod2(serverKM)
	if _, err := tlsConn.Write(skBytes); err != nil {
		return err
	}
	msg, err := control.ReadControlMessage(tlsConn)
	if err != nil {
		return err
	}
	if msg != "PUSH_REQUEST" {
		return errors.New("expected PUSH_REQUEST")
	}
	pushReply := "PUSH_REPLY,ifconfig 10.8.0.6 255.255.255.0,topology subnet,peer-id " + itoa(peerID) +
		",cipher " + cipher + ",tun-mtu 1500,ping 10,ping-restart 60"

	cs := tlsConn.ConnectionState()
	mat, err := cs.ExportKeyingMaterial(control.ExportLabel, nil, control.DataKeyMaterialLen)
	if err != nil {
		return err
	}
	keyLen := 32
	if cipher == "AES-128-GCM" {
		keyLen = 16
	}
	serverSlot, err := data.NewSlot(data.SlotConfig{
		KeyID:   0,
		PeerID:  peerID,
		Cipher:  cipher,
		SendKey: mat[128 : 128+keyLen],
		SendIV:  [data.ImplicitIVLen]byte(mat[192 : 192+data.ImplicitIVLen]),
		RecvKey: mat[0:keyLen],
		RecvIV:  [data.ImplicitIVLen]byte(mat[64 : 64+data.ImplicitIVLen]),
	})
	if err != nil {
		return err
	}
	// Install the slot before PUSH_REPLY: the client may send data as soon as
	// it gets the reply, and the reader drops data that has no slot yet.
	slotMu.Lock()
	activeSlot = serverSlot
	slotMu.Unlock()
	if err := control.WriteControlMessage(tlsConn, pushReply); err != nil {
		return err
	}

	<-ctx.Done()
	return ctx.Err()
}

// TestRekeyMultipleCycles validates that the key-id rotation handles
// multiple rekeys: 0 → 1 → 2 → 3, with continuous data flow.
func TestRekeyMultipleCycles(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	var staticKey [tlscrypt.StaticKeyLen]byte
	_, _ = rand.Read(staticKey[:])
	serverWrap, _ := tlscrypt.New(staticKey, tlscrypt.DirectionNormal)

	cTr, sTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)
	const peerID = uint32(22)
	const cipher = "CHACHA20-POLY1305"

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- runRekeyAwareServer(ctx, sTr, serverWrap, cert, peerID, cipher, serverKeyHold, t)
	}()

	sess, err := session.DialWithTransport(ctx, session.Config{
		Network:    "memory",
		RemoteAddr: "memB",
		TLSConfig: &tls.Config{
			ServerName: "localhost",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS13,
		},
		TLSCryptV1:       staticKey[:],
		Ciphers:          []string{cipher},
		TransitionWindow: 500 * time.Millisecond, // fast retirement for the test
	}, cTr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = sess.Close() }()

	for i := range 4 {
		echoCheck(t, sess, fmt.Appendf(nil, "gen-%d-before", i))
		if i == 3 {
			break
		}
		rkCtx, rkCancel := context.WithTimeout(ctx, 10*time.Second)
		err := sess.Rekey(rkCtx)
		rkCancel()
		if err != nil {
			t.Fatalf("rekey %d: %v", i, err)
		}
	}

	_ = sess.Close()
	cancel()
	select {
	case <-srvDone:
	case <-time.After(2 * time.Second):
	}
}

// TestRekeySoftReset verifies that an established session goes
// through one full soft-reset rekey cycle and data continues to flow right
// after it. For the key it flows on, see TestRekeyLosesNoPackets.
func TestRekeySoftReset(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var staticKey [tlscrypt.StaticKeyLen]byte
	_, _ = rand.Read(staticKey[:])
	serverWrap, _ := tlscrypt.New(staticKey, tlscrypt.DirectionNormal)

	cTr, sTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)
	const peerID = uint32(11)
	const cipher = "AES-256-GCM"

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- runRekeyAwareServer(ctx, sTr, serverWrap, cert, peerID, cipher, serverKeyHold, t)
	}()

	sess, err := session.DialWithTransport(ctx, session.Config{
		Network:    "memory",
		RemoteAddr: "memB",
		TLSConfig: &tls.Config{
			ServerName: "localhost",
			RootCAs:    pool,
			MinVersion: tls.VersionTLS13,
		},
		TLSCryptV1:       staticKey[:],
		Ciphers:          []string{cipher},
		TransitionWindow: 2 * time.Second,
	}, cTr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// Pre-rekey echo round-trip on key-id 0.
	echoCheck(t, sess, []byte("before-rekey"))

	// Trigger rekey explicitly.
	rkCtx, rkCancel := context.WithTimeout(ctx, 15*time.Second)
	defer rkCancel()
	if err := sess.Rekey(rkCtx); err != nil {
		t.Fatalf("Rekey: %v", err)
	}

	// Post-rekey echo: the very first packet must get through.
	echoCheck(t, sess, []byte("after-rekey-1"))
	echoCheck(t, sess, []byte("after-rekey-2"))

	_ = sess.Close()
	select {
	case err := <-srvDone:
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, transport.ErrClosed) {
			t.Logf("server returned: %v", err)
		}
	case <-time.After(2 * time.Second):
	}
}

// staleControlRecorder records control packets written on any key-id other than
// the one the latest SOFT_RESET switched to.
type staleControlRecorder struct {
	transport.PacketConn
	mu         sync.Mutex
	current    uint8
	softResets map[uint8]struct{} // key-ids a SOFT_RESET was sent on
	stale      []string
}

func (r *staleControlRecorder) WritePacket(ctx context.Context, p []byte) error {
	if opcode, kid := proto.UnpackOpcodeKID(p[0]); opcode.IsControl() {
		r.mu.Lock()
		if opcode == proto.PControlSoftResetV1 {
			r.current = kid
			if r.softResets == nil {
				r.softResets = make(map[uint8]struct{})
			}
			r.softResets[kid] = struct{}{}
		}
		if kid != r.current {
			r.stale = append(r.stale, fmt.Sprintf("opcode %v kid %d (current %d)", opcode, kid, r.current))
		}
		r.mu.Unlock()
	}
	return r.PacketConn.WritePacket(ctx, p)
}

func (r *staleControlRecorder) stalePackets() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.stale)
}

func (r *staleControlRecorder) rekeys() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.softResets)
}

// TestRekeyRestartsRenegTimer verifies that Config.Reneg counts from the last
// completed rekey, whoever started it, and not from the start of the session.
func TestRekeyRestartsRenegTimer(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var staticKey [tlscrypt.StaticKeyLen]byte
	_, _ = rand.Read(staticKey[:])
	serverWrap, _ := tlscrypt.New(staticKey, tlscrypt.DirectionNormal)

	cTr, sTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)
	const cipher = "AES-256-GCM"
	go func() { _ = runRekeyAwareServer(ctx, sTr, serverWrap, cert, 11, cipher, serverKeyHold, t) }()

	const reneg = 4 * time.Second
	rec := &staleControlRecorder{PacketConn: cTr}
	sess, err := session.DialWithTransport(ctx, session.Config{
		Network:    "memory",
		RemoteAddr: "memB",
		TLSConfig:  &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS13},
		TLSCryptV1: staticKey[:],
		Ciphers:    []string{cipher},
		Reneg:      reneg,
	}, rec)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = sess.Close() }()

	time.Sleep(reneg / 2)
	if err := sess.Rekey(ctx); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	// Past the session-start deadline (reneg/2 from now, plus the watch's 1s
	// tick), but before the one counted from the rekey above.
	time.Sleep(reneg/2 + 1300*time.Millisecond)
	if got := rec.rekeys(); got != 1 {
		t.Fatalf("%d rekeys, want 1: the timer was not restarted by the explicit rekey", got)
	}
	// The restarted timer still fires.
	for deadline := time.Now().Add(reneg); rec.rekeys() < 2; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("scheduled rekey never fired after the timer restart")
		}
	}
}

// TestScheduledRekeyFails verifies what a failed rekey scheduled by Config.Reneg
// does to the session. A server that ignores it leaves the session as it was, and
// it is asked again soon, not a whole interval later. The session ends only if the
// server had accepted the rekey, or if the current key is used up.
func TestScheduledRekeyFails(t *testing.T) {
	t.Parallel()
	const reneg = 4 * session.RenegRetryPause
	// echoFor keeps the session busy, or else ping-restart would end it.
	echoFor := func(t *testing.T, sess *session.Session, d time.Duration) {
		t.Helper()
		for start := time.Now(); time.Since(start) < d; time.Sleep(10 * time.Second) {
			echoCheck(t, sess, fmt.Appendf(nil, "after %s", time.Since(start)))
		}
	}
	run := func(name string, check func(*testing.T, *session.Session, *rekeyRecorder)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				sess, rec := dialRekeyRecorded(ctx, t, serverKeyHold, reneg)
				check(t, sess, rec)
			})
		})
	}
	run("ignored", func(t *testing.T, sess *session.Session, rec *rekeyRecorder) {
		rec.set(func(r *rekeyRecorder) { r.dropSoftResets = math.MaxInt })
		start := time.Now()
		echoFor(t, sess, 2*reneg)
		rec.set(func(r *rekeyRecorder) {
			r.dropSoftResets = 0
			if first := r.softResets[0].Sub(start); first < reneg-time.Second {
				t.Errorf("first attempt after %s, want %s", first, reneg)
			}
			// An attempt sends SOFT_RESETs for one of its two minutes, so the
			// pause between them is a minute longer than the one between attempts.
			var pauses []time.Duration
			for i, at := range r.softResets {
				if i > 0 && at.Sub(r.softResets[i-1]) > time.Minute {
					pauses = append(pauses, at.Sub(r.softResets[i-1]))
				}
			}
			if len(pauses) != 2 || slices.Min(pauses) < session.RenegRetryPause ||
				slices.Max(pauses) > session.RenegRetryPause+2*time.Minute {
				t.Errorf("got pauses %v between the attempts, want 2 of about %s", pauses, session.RenegRetryPause)
			}
		})
		rec.waitDataOut(t, 1, 2*session.RenegRetryPause)
		echoCheck(t, sess, []byte("after-rekey"))
	})
	run("collides with a refused Rekey", func(t *testing.T, sess *session.Session, rec *rekeyRecorder) {
		echoFor(t, sess, reneg-time.Minute)
		rec.set(func(r *rekeyRecorder) { r.dropSoftResets = math.MaxInt })
		if err := sess.Rekey(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Rekey: got %v, want a timeout", err)
		}
		rec.set(func(r *rekeyRecorder) { r.dropSoftResets = 0 })
		rec.waitDataOut(t, 1, 2*session.RenegRetryPause)
	})
	run("ignored, key used up", func(t *testing.T, sess *session.Session, rec *rekeyRecorder) {
		rec.set(func(r *rekeyRecorder) { r.dropSoftResets = math.MaxInt })
		session.ExhaustActiveSlot(t, sess)
		time.Sleep(3 * time.Minute)
		var re *session.RestartError
		if err := sess.CloseErr(); !errors.As(err, &re) || !strings.Contains(re.Reason, "auto-rekey failed") {
			t.Fatalf("CloseErr: got %v, want a RestartError for the failed rekey", err)
		}
	})
	run("server silent after TLS", func(t *testing.T, sess *session.Session, rec *rekeyRecorder) {
		rec.set(func(r *rekeyRecorder) { r.stallAfterTLS = true })
		echoFor(t, sess, reneg)
		time.Sleep(3 * time.Minute)
		checkRestarting(t, sess, rec)
	})
}

// TestRekeySilencesOldControlChannel verifies that a rekey leaves nothing on
// the old key-id's control channel — in particular no TLS close_notify from
// closing the previous tls.Conn. OpenVPN over TCP drops the client on the first
// such packet (issue #14).
func TestRekeySilencesOldControlChannel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var staticKey [tlscrypt.StaticKeyLen]byte
	_, _ = rand.Read(staticKey[:])
	serverWrap, _ := tlscrypt.New(staticKey, tlscrypt.DirectionNormal)

	cTr, sTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)
	const cipher = "AES-256-GCM"
	go func() { _ = runRekeyAwareServer(ctx, sTr, serverWrap, cert, 11, cipher, serverKeyHold, t) }()

	rec := &staleControlRecorder{PacketConn: cTr}
	sess, err := session.DialWithTransport(ctx, session.Config{
		Network:    "memory",
		RemoteAddr: "memB",
		TLSConfig:  &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS13},
		TLSCryptV1: staticKey[:],
		Ciphers:    []string{cipher},
	}, rec)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// Long enough for the pending ACKs of a finished handshake to go out
	// (reliable.AckFlushDelay) and for a stray packet to show up.
	const settle = 10 * reliable.AckFlushDelay
	// The first two come while the last ACK of the previous key exchange is still
	// pending. The server refuses a SOFT_RESET until it has that ACK, so a rekey
	// that sends them in the wrong order also needs a retransmit to succeed.
	for i, pause := range []time.Duration{0, 0, settle} {
		time.Sleep(pause)
		start := time.Now()
		if err := sess.Rekey(ctx); err != nil {
			t.Fatalf("rekey %d: %v", i, err)
		}
		if took := time.Since(start); took >= reliable.InitialRetransmit {
			t.Errorf("rekey %d took %s: the server refused the first SOFT_RESET", i, took)
		}
		if i == 0 {
			continue
		}
		time.Sleep(settle)
		if stale := rec.stalePackets(); len(stale) > 0 {
			t.Fatalf("rekey %d: control packets on a retired key-id: %v", i, stale)
		}
		echoCheck(t, sess, []byte("after-rekey"))
	}
}

// rekeyRecorder watches the wire of a client during rekeys and notes what the
// client may not do: send data on a key before the server is known to have it,
// or start TLS on a new key-id before the server has answered the SOFT_RESET.
type rekeyRecorder struct {
	transport.PacketConn
	// dropSoftResets is how many SOFT_RESETs to lose, as if the server ignored
	// them.
	dropSoftResets int
	// stallAfterTLS loses everything the server sends on a new key-id's control
	// channel once the client has finished the TLS handshake there.
	stallAfterTLS bool
	// mute loses everything the server sends on a new key-id's control channel.
	mute  bool
	stale *staleControlRecorder

	mu          sync.Mutex
	softResets  []time.Time         // when the client sent one, lost or not
	tlsIn       map[uint8]bool      // key-ids the server has sent TLS records on
	stalled     map[uint8]bool      // key-ids stallAfterTLS has kicked in on
	dataIn      map[uint8]bool      // key-ids the server has sent data on
	dataOut     map[uint8]time.Time // first data packet sent per key-id
	controlIn   map[uint8]bool      // key-ids the server has sent control packets on
	dataEarly   int                 // data packets sent on a key-id not in dataIn
	tlsTooEarly int                 // P_CONTROL_V1 sent on a key-id not in controlIn
}

func newRekeyRecorder(c transport.PacketConn) *rekeyRecorder {
	stale := &staleControlRecorder{PacketConn: c}
	return &rekeyRecorder{
		PacketConn: stale,
		stale:      stale,
		tlsIn:      make(map[uint8]bool),
		stalled:    make(map[uint8]bool),
		dataIn:     map[uint8]bool{0: true},
		dataOut:    make(map[uint8]time.Time),
		controlIn:  map[uint8]bool{0: true},
	}
}

// set changes the settings above.
func (r *rekeyRecorder) set(change func(*rekeyRecorder)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	change(r)
}

func (r *rekeyRecorder) ReadPacket(ctx context.Context) ([]byte, error) {
	for {
		p, err := r.PacketConn.ReadPacket(ctx)
		if err != nil || len(p) == 0 {
			return p, err
		}
		opcode, kid := proto.UnpackOpcodeKID(p[0])
		r.mu.Lock()
		drop := false
		switch {
		case opcode.IsData():
			r.dataIn[kid] = true
		case r.stalled[kid], r.mute && kid != 0:
			drop = true
		default:
			r.controlIn[kid] = true
			if opcode == proto.PControlV1 {
				r.tlsIn[kid] = true
			}
		}
		r.mu.Unlock()
		if !drop {
			return p, nil
		}
	}
}

func (r *rekeyRecorder) WritePacket(ctx context.Context, p []byte) error {
	opcode, kid := proto.UnpackOpcodeKID(p[0])
	r.mu.Lock()
	drop := false
	switch {
	case opcode.IsData():
		if _, ok := r.dataOut[kid]; !ok {
			r.dataOut[kid] = time.Now()
		}
		if !r.dataIn[kid] {
			r.dataEarly++
		}
	case opcode == proto.PControlSoftResetV1:
		r.softResets = append(r.softResets, time.Now())
		if r.dropSoftResets > 0 {
			r.dropSoftResets--
			drop = true
		}
	case opcode == proto.PControlV1 && !r.controlIn[kid]:
		r.tlsTooEarly++
	case opcode == proto.PControlV1 && kid != 0 && r.tlsIn[kid] && r.stallAfterTLS:
		r.stalled[kid] = true
	}
	r.mu.Unlock()
	if drop {
		return nil
	}
	return r.PacketConn.WritePacket(ctx, p)
}

// waitDataOut waits for the first data packet sent on kid.
func (r *rekeyRecorder) waitDataOut(t *testing.T, kid uint8, timeout time.Duration) time.Time {
	t.Helper()
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		r.mu.Lock()
		at, ok := r.dataOut[kid]
		r.mu.Unlock()
		if ok {
			return at
		}
	}
	t.Fatalf("no data sent on key-id %d within %s", kid, timeout)
	return time.Time{}
}

// dialRekeyRecorded opens a session to a fresh runRekeyAwareServer through a
// rekeyRecorder.
func dialRekeyRecorded(ctx context.Context, t *testing.T, keyHold, reneg time.Duration) (*session.Session, *rekeyRecorder) {
	t.Helper()
	var staticKey [tlscrypt.StaticKeyLen]byte
	_, _ = rand.Read(staticKey[:])
	serverWrap, err := tlscrypt.New(staticKey, tlscrypt.DirectionNormal)
	if err != nil {
		t.Fatal(err)
	}
	cTr, sTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)
	const cipher = "AES-256-GCM"
	go func() { _ = runRekeyAwareServer(ctx, sTr, serverWrap, cert, 11, cipher, keyHold, t) }()

	rec := newRekeyRecorder(cTr)
	sess, err := session.DialWithTransport(ctx, session.Config{
		Network:    "memory",
		RemoteAddr: "memB",
		TLSConfig:  &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS13},
		TLSCryptV1: staticKey[:],
		Ciphers:    []string{cipher},
		Reneg:      reneg,
	}, rec)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess, rec
}

// echoStream sends a numbered packet every millisecond and reports the ones
// the server did not echo.
type echoStream struct {
	stop chan struct{}
	done chan struct{}
	sent int

	mu  sync.Mutex
	got map[string]bool
}

func startEchoStream(t *testing.T, sess *session.Session) *echoStream {
	t.Helper()
	e := &echoStream{stop: make(chan struct{}), done: make(chan struct{}), got: make(map[string]bool)}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, err := sess.Read(buf)
			if err != nil {
				return
			}
			e.mu.Lock()
			e.got[string(buf[:n])] = true
			e.mu.Unlock()
		}
	}()
	go func() {
		defer close(e.done)
		for {
			select {
			case <-e.stop:
				return
			case <-time.After(time.Millisecond):
			}
			if _, err := sess.Write([]byte(itoa(uint32(e.sent)))); err != nil {
				t.Errorf("Write %d: %v", e.sent, err)
				return
			}
			e.sent++
		}
	}()
	return e
}

// lost stops the stream, waits for the last echoes and returns the missing ones.
func (e *echoStream) lost() []string {
	close(e.stop)
	<-e.done
	var missing []string
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		missing = missing[:0]
		e.mu.Lock()
		for i := range e.sent {
			if s := itoa(uint32(i)); !e.got[s] {
				missing = append(missing, s)
			}
		}
		e.mu.Unlock()
		if len(missing) == 0 {
			break
		}
	}
	return missing
}

// TestRekeyLosesNoPackets verifies that a steady packet stream survives rekeys
// without a gap: the client keeps sending on the old key until the server has
// shown that it has the new one, then follows it.
func TestRekeyLosesNoPackets(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	sess, rec := dialRekeyRecorded(ctx, t, 300*time.Millisecond, 0)

	stream := startEchoStream(t, sess)
	for kid := uint8(1); kid <= 3; kid++ {
		if err := sess.Rekey(ctx); err != nil {
			t.Fatalf("rekey %d: %v", kid, err)
		}
		// Long before the switch by timer, which would take a minute.
		rec.waitDataOut(t, kid, 10*time.Second)
	}
	if lost := stream.lost(); len(lost) > 0 {
		t.Errorf("%d of %d packets lost: %v", len(lost), stream.sent, lost)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.dataEarly > 0 {
		t.Errorf("%d data packets sent on a key the server had not used yet", rec.dataEarly)
	}
}

// TestRekeySwitchesKeyByTimer verifies that the client leaves the old key on
// its own, Reneg/2 after the rekey, when the server never sends anything on the
// new one.
func TestRekeySwitchesKeyByTimer(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	const reneg = 4 * time.Second
	sess, rec := dialRekeyRecorded(ctx, t, time.Hour, reneg)

	stream := startEchoStream(t, sess)
	if err := sess.Rekey(ctx); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	rekeyed := time.Now()
	held := rec.waitDataOut(t, 1, reneg).Sub(rekeyed)
	if want := reneg/2 - 100*time.Millisecond; held < want {
		t.Errorf("old key left after %s, want at least %s", held, want)
	}
	time.Sleep(50 * time.Millisecond) // some traffic on the new key
	if lost := stream.lost(); len(lost) > 0 {
		t.Errorf("%d of %d packets lost: %v", len(lost), stream.sent, lost)
	}
}

// TestRekeyWaitsForSoftResetAck verifies that the TLS handshake of a rekey
// starts only after the server has acknowledged the SOFT_RESET. A server that
// ignores the SOFT_RESET (OpenVPN 2.7.10+ does so shortly after a key exchange)
// is still on the old key-id, and any other control packet on the new one is a
// "key IDs out of sync" error there, which drops the client over TCP.
func TestRekeyWaitsForSoftResetAck(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	sess, rec := dialRekeyRecorded(ctx, t, serverKeyHold, 0)

	rec.set(func(r *rekeyRecorder) { r.dropSoftResets = 1 })
	if err := sess.Rekey(ctx); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	rec.mu.Lock()
	if rec.tlsTooEarly > 0 {
		t.Errorf("%d TLS packets sent before the server answered the SOFT_RESET", rec.tlsTooEarly)
	}
	rec.mu.Unlock()
	echoCheck(t, sess, []byte("after-rekey"))
}

// TestRekeyGivesUp verifies that a rekey the server never finishes ends on its
// own, whatever ctx the caller passes. If the server has not accepted it, the
// session goes on and the next rekey works. If it has, the old control channel is
// dead and the session ends with a RestartError.
func TestRekeyGivesUp(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		sabotage func(*rekeyRecorder)
		timeout  time.Duration // of the caller's ctx, 0 = none
		stage    string        // where the rekey gets stuck
		accepted bool          // by the server
	}{
		"SOFT_RESET ignored": {
			func(r *rekeyRecorder) { r.dropSoftResets = math.MaxInt }, 0, "TLS handshake", false,
		},
		"SOFT_RESET ignored, caller deadline": {
			func(r *rekeyRecorder) { r.dropSoftResets = math.MaxInt }, 5 * time.Second, "TLS handshake", false,
		},
		"server silent after TLS": {
			func(r *rekeyRecorder) { r.stallAfterTLS = true }, 0, "KEY_METHOD 2", true,
		},
		"server silent after TLS, caller deadline": {
			func(r *rekeyRecorder) { r.stallAfterTLS = true }, 5 * time.Second, "KEY_METHOD 2", true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				sess, rec := dialRekeyRecorded(ctx, t, serverKeyHold, 0)
				rec.set(tc.sabotage)

				rkCtx, limit := context.Background(), 5*time.Minute
				if tc.timeout > 0 {
					var rkCancel context.CancelFunc
					rkCtx, rkCancel = context.WithTimeout(rkCtx, tc.timeout)
					defer rkCancel()
					limit = tc.timeout + time.Second
				}
				done := make(chan error, 1)
				go func() { done <- sess.Rekey(rkCtx) }()
				select {
				case err := <-done:
					if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), tc.stage) {
						t.Fatalf("Rekey: got %v, want a timeout in %s", err, tc.stage)
					}
				case <-time.After(limit):
					t.Fatalf("Rekey still running after %s", limit)
				}

				if tc.accepted {
					checkRestarting(t, sess, rec)
					return
				}
				if err := sess.CloseErr(); err != nil {
					t.Fatalf("session closed after a refused rekey: %v", err)
				}
				echoCheck(t, sess, []byte("after-refused-rekey"))
				rec.set(func(r *rekeyRecorder) { r.dropSoftResets = 0 })
				if err := sess.Rekey(ctx); err != nil {
					t.Fatalf("next Rekey: %v", err)
				}
				echoCheck(t, sess, []byte("after-rekey"))
			})
		})
	}
}

// checkRestarting verifies that a failed rekey has closed the session for a
// restart, and that nothing was sent on the old key-id's control channel, not even
// EXIT.
func checkRestarting(t *testing.T, sess *session.Session, rec *rekeyRecorder) {
	t.Helper()
	time.Sleep(time.Second) // more than Close spends on an EXIT nobody answers
	var re *session.RestartError
	if err := sess.CloseErr(); !errors.As(err, &re) || !strings.Contains(re.Reason, "rekey failed") {
		t.Fatalf("CloseErr: got %v, want a RestartError for the failed rekey", err)
	}
	if !sess.IsClosed() {
		t.Error("session is still open")
	}
	if _, err := sess.Write([]byte("too-late")); !errors.As(err, &re) {
		t.Errorf("Write: got %v, want the RestartError", err)
	}
	if stale := rec.stale.stalePackets(); len(stale) > 0 {
		t.Errorf("control packets on a retired key-id: %v", stale)
	}
}

// TestRekeyAbortedBeforeAnswer verifies what becomes of a rekey that ends before
// the client learns that the server has accepted it. The server repeats its own
// SOFT_RESET, so the client answers it like a rekey the server has started. That
// one either succeeds, or it costs the session like any other.
func TestRekeyAbortedBeforeAnswer(t *testing.T) {
	t.Parallel()
	for name, stall := range map[string]bool{"server finishes": false, "server silent after TLS": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				sess, rec := dialRekeyRecorded(ctx, t, serverKeyHold, 0)
				rec.set(func(r *rekeyRecorder) { r.mute, r.stallAfterTLS = true, stall })

				rkCtx, rkCancel := context.WithTimeout(ctx, time.Second)
				defer rkCancel()
				if err := sess.Rekey(rkCtx); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("Rekey: got %v, want a timeout", err)
				}
				if err := sess.CloseErr(); err != nil {
					t.Fatalf("session closed without a sign from the server: %v", err)
				}
				echoCheck(t, sess, []byte("after-aborted-rekey"))
				rec.set(func(r *rekeyRecorder) { r.mute = false })

				if stall {
					time.Sleep(5 * time.Minute)
					checkRestarting(t, sess, rec)
					return
				}
				time.Sleep(time.Minute)
				echoCheck(t, sess, []byte("after-server-rekey"))
				rec.waitDataOut(t, 1, time.Second)
				if err := sess.Rekey(ctx); err != nil {
					t.Fatalf("next Rekey: %v", err)
				}
				echoCheck(t, sess, []byte("after-next-rekey"))
			})
		})
	}
}

// TestCloseDuringRekey verifies that closing the session while a rekey is halfway
// through stays a plain close: a RestartError would make AutoReconnect dial again.
func TestCloseDuringRekey(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sess, rec := dialRekeyRecorded(ctx, t, serverKeyHold, 0)
		rec.set(func(r *rekeyRecorder) { r.stallAfterTLS = true })
		done := make(chan error, 1)
		go func() { done <- sess.Rekey(ctx) }()
		time.Sleep(10 * time.Second)
		_ = sess.Close()
		if err := <-done; err == nil {
			t.Error("Rekey succeeded on a closed session")
		}
		time.Sleep(time.Second)
		if err := sess.CloseErr(); err != nil {
			t.Errorf("CloseErr: got %v, want nil", err)
		}
	})
}

// TestWriteReportsRestartAfterFailedRekey verifies that a write which had to rekey
// first gets the RestartError when that rekey costs the session. The Tunnel
// reconnects on it and repeats the write; a timeout it would pass on to the caller.
func TestWriteReportsRestartAfterFailedRekey(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sess, rec := dialRekeyRecorded(ctx, t, serverKeyHold, 0)
		rec.set(func(r *rekeyRecorder) { r.stallAfterTLS = true })
		session.ExhaustActiveSlot(t, sess)
		_, err := sess.Write([]byte("needs-new-key"))
		var re *session.RestartError
		if !errors.As(err, &re) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Write: got %v, want a RestartError that is no timeout", err)
		}
		checkRestarting(t, sess, rec)
	})
}

// TestRekeyServerKeepsOldKey verifies that data on the old key is accepted for
// as long as a server may send it. That is min(hand-window, reneg-sec/2) after
// the rekey, and hand-window is a server setting the client does not learn.
func TestRekeyServerKeepsOldKey(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		const handWindow = 5 * time.Minute
		sess, _ := dialRekeyRecorded(ctx, t, handWindow, 0)
		if err := sess.Rekey(ctx); err != nil {
			t.Fatalf("Rekey: %v", err)
		}
		for start := time.Now(); time.Since(start) < handWindow+time.Minute; time.Sleep(10 * time.Second) {
			echoCheck(t, sess, fmt.Appendf(nil, "%s after the rekey", time.Since(start)))
		}
	})
}

func echoCheck(t *testing.T, sess *session.Session, payload []byte) {
	t.Helper()
	if _, err := sess.Write(payload); err != nil {
		t.Fatalf("Write %q: %v", payload, err)
	}
	buf := make([]byte, 1500)
	rch := make(chan []byte, 1)
	go func() {
		n, _ := sess.Read(buf)
		rch <- buf[:n]
	}()
	select {
	case got := <-rch:
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch: got %q want %q", got, payload)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("echo timeout for %q", payload)
	}
}

// serverKeyHold is how long the simulated server keeps sending on the old key
// after a rekey, for tests that don't care about the exact moment.
const serverKeyHold = 100 * time.Millisecond

// runRekeyAwareServer is a server simulator that maintains its own per-key-id
// slot/layer tables and handles soft-reset rekey from the client. keyHold is
// how long it keeps sending on the old key after a rekey.
func runRekeyAwareServer(
	ctx context.Context,
	tr transport.PacketConn,
	wrap *tlscrypt.Wrapper,
	cert tls.Certificate,
	peerID uint32,
	cipher string,
	keyHold time.Duration,
	t *testing.T,
) error {
	t.Helper()

	type serverState struct {
		mu          sync.Mutex
		layers      map[uint8]*reliable.Layer
		newestLayer *reliable.Layer // of the last key exchange, finished or not
		slots       map[uint8]*data.Slot
		active      uint8 // key-id used for sending
		newest      uint8 // key-id of the last finished key exchange
		negotiating bool  // a key exchange is under way
	}
	state := &serverState{
		layers:      make(map[uint8]*reliable.Layer),
		slots:       make(map[uint8]*data.Slot),
		negotiating: true,
	}

	pumpCtx, pumpCancel := context.WithCancel(ctx)
	defer pumpCancel()

	getSlot := func(kid uint8) *data.Slot {
		state.mu.Lock()
		defer state.mu.Unlock()
		return state.slots[kid]
	}
	activeSlot := func() *data.Slot {
		state.mu.Lock()
		defer state.mu.Unlock()
		return state.slots[state.active]
	}
	getLayer := func(kid uint8) *reliable.Layer {
		state.mu.Lock()
		defer state.mu.Unlock()
		return state.layers[kid]
	}
	installLayer := func(kid uint8, l *reliable.Layer) {
		state.mu.Lock()
		defer state.mu.Unlock()
		state.layers[kid] = l
		state.newestLayer = l
	}
	// installSlot takes the key of a rekey into use the way OpenVPN does (ssl.c):
	// data on it is accepted only once the client has ACKed the whole handshake
	// (S_SENT_KEY && reliable_empty), and the server itself keeps sending on the
	// old key for keyHold more (tls_select_encryption_key).
	installSlot := func(layer *reliable.Layer, s *data.Slot) {
		for layer.QueueLen() > 0 {
			select {
			case <-pumpCtx.Done():
				return
			case <-time.After(time.Millisecond):
			}
		}
		state.mu.Lock()
		defer state.mu.Unlock()
		state.slots[s.KeyID] = s
		state.newest = s.KeyID
		state.negotiating = false
		time.AfterFunc(keyHold, func() {
			state.mu.Lock()
			defer state.mu.Unlock()
			if state.slots[s.KeyID] == s {
				state.active = s.KeyID
			}
		})
	}
	// softReset frees every key but the newest (key_state_soft_reset). It
	// refuses while the previous exchange is unfinished.
	softReset := func() bool {
		state.mu.Lock()
		defer state.mu.Unlock()
		// OpenVPN acts on the client's last ACK before it reads the next packet,
		// installSlot only polls for it. Give it time to notice.
		for state.negotiating && state.newestLayer.QueueLen() == 0 && pumpCtx.Err() == nil {
			state.mu.Unlock()
			time.Sleep(time.Millisecond)
			state.mu.Lock()
		}
		if state.negotiating {
			return false
		}
		state.negotiating = true
		for kid := range state.slots {
			if kid != state.newest {
				delete(state.slots, kid)
			}
		}
		state.active = state.newest
		return true
	}

	startWriter := func(layer *reliable.Layer) {
		go func() {
			for {
				select {
				case <-pumpCtx.Done():
					return
				case out, ok := <-layer.Outbound():
					if !ok {
						return
					}
					var body []byte
					var err error
					if out.IsAck() {
						body, err = proto.MarshalAckPayload(out.Ack)
					} else {
						body, err = proto.MarshalControlPayload(out.Payload)
					}
					if err != nil {
						return
					}
					opcodeKID := proto.PackOpcodeKID(out.Opcode, out.KeyID)
					wrapped := wrap.Wrap(opcodeKID, out.SessionID, body)
					if err := tr.WritePacket(pumpCtx, wrapped); err != nil {
						return
					}
				}
			}
		}()
		go func() {
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-pumpCtx.Done():
					return
				case <-ticker.C:
					if err := layer.Tick(); err != nil {
						return
					}
				}
			}
		}()
	}

	// runServerHandshake performs the server-side TLS+KEY_METHOD 2 sequence
	// on a layer. For the initial handshake (initial=true) it also sends a
	// PUSH_REPLY; for a rekey it does not.
	runServerHandshake := func(layer *reliable.Layer, kid uint8, initial bool) error {
		adapter := reliable.NewAdapter(layer, tr.LocalAddr(), tr.RemoteAddr())
		tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		tlsConn := tls.Server(adapter, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return err
		}
		// Server doesn't close tlsConn — used later for keying material.
		if _, err := control.ReadKeyMethod2(tlsConn, false, false); err != nil {
			return err
		}
		cs := tlsConn.ConnectionState()
		mat, err := cs.ExportKeyingMaterial(control.ExportLabel, nil, control.DataKeyMaterialLen)
		if err != nil {
			return err
		}
		keyLen := 32
		if cipher == "AES-128-GCM" {
			keyLen = 16
		}
		slot, err := data.NewSlot(data.SlotConfig{
			KeyID:   kid,
			PeerID:  peerID,
			Cipher:  cipher,
			SendKey: mat[128 : 128+keyLen],
			SendIV:  [data.ImplicitIVLen]byte(mat[192 : 192+data.ImplicitIVLen]),
			RecvKey: mat[0:keyLen],
			RecvIV:  [data.ImplicitIVLen]byte(mat[64 : 64+data.ImplicitIVLen]),
		})
		if err != nil {
			return err
		}
		if initial {
			// Before PUSH_REPLY: the client may send data as soon as it gets it.
			state.mu.Lock()
			state.slots[kid] = slot
			state.negotiating = false
			state.mu.Unlock()
		}
		serverKM := proto.KeyMethod2{
			IsServer: true,
			Options:  "V4,dev-type tun,link-mtu 1559,tun-mtu 1500,proto UDPv4,cipher " + cipher + ",auth SHA256,keysize 256,key-method 2,tls-server",
			PeerInfo: "IV_VER=2.6.0\n",
		}
		_, _ = rand.Read(serverKM.Random1[:])
		_, _ = rand.Read(serverKM.Random2[:])
		skBytes, _ := proto.MarshalKeyMethod2(serverKM)
		if _, err := tlsConn.Write(skBytes); err != nil {
			return err
		}
		if initial {
			msg, err := control.ReadControlMessage(tlsConn)
			if err != nil {
				return err
			}
			if msg != "PUSH_REQUEST" {
				return errors.New("expected PUSH_REQUEST")
			}
			// A long ping-restart, because this server sends no PINGs of its own:
			// a client that can't send either gets nothing from it.
			pushReply := "PUSH_REPLY,ifconfig 10.8.0.6 255.255.255.0,topology subnet,peer-id " + itoa(peerID) +
				",cipher " + cipher + ",tun-mtu 1500,ping 10,ping-restart 600"
			if err := control.WriteControlMessage(tlsConn, pushReply); err != nil {
				return err
			}
		}
		if !initial {
			installSlot(layer, slot)
		}
		return nil
	}

	// Initial server layer (key-id 0).
	initialLayer := reliable.New(reliable.Config{LocalSessionID: 0x5E5E5E5E5E5E5E5E, InitialKeyID: 0})
	installLayer(0, initialLayer)
	startWriter(initialLayer)
	if err := initialLayer.SendHardReset(proto.PControlHardResetServerV2); err != nil {
		return err
	}

	// Reader goroutine: demuxes by key-id, spawns rekey handshakes.
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			pkt, err := tr.ReadPacket(pumpCtx)
			if err != nil {
				return
			}
			if len(pkt) < 1 {
				continue
			}
			opcode, kid := proto.UnpackOpcodeKID(pkt[0])
			if opcode.IsData() {
				slot := getSlot(kid)
				if slot == nil {
					continue
				}
				plain, err := slot.Open(pkt)
				if err != nil {
					continue
				}
				echo, err := activeSlot().Seal(plain)
				if err != nil {
					return
				}
				_ = tr.WritePacket(pumpCtx, echo)
				continue
			}
			// Control packet — route to layer; a SOFT_RESET creates one on a
			// new kid, anything else there is "key IDs out of sync".
			layer := getLayer(kid)
			if layer == nil {
				if opcode != proto.PControlSoftResetV1 || !softReset() {
					continue
				}
				newLayer := reliable.New(reliable.Config{
					LocalSessionID: 0x5E5E5E5E5E5E5E5E,
					InitialKeyID:   kid,
				})
				if sid, ok := initialLayer.RemoteSessionID(); ok {
					newLayer.SetRemoteSessionID(sid)
				}
				installLayer(kid, newLayer)
				startWriter(newLayer)
				// The server answers with a SOFT_RESET of its own (ssl.c, S_INITIAL).
				if err := newLayer.SendHardReset(proto.PControlSoftResetV1); err != nil {
					return
				}
				// Spawn a server-side rekey handshake.
				go func(l *reliable.Layer, k uint8) {
					if err := runServerHandshake(l, k, false); err != nil {
						t.Logf("server rekey handshake (kid=%d): %v", k, err)
					}
				}(newLayer, kid)
				layer = newLayer
			}
			opcodeKID, sid, _, plain, err := wrap.Unwrap(pkt)
			if err != nil {
				continue
			}
			_, kid2 := proto.UnpackOpcodeKID(opcodeKID)
			in := reliable.InPacket{Opcode: opcode, KeyID: kid2, SessionID: sid}
			if opcode == proto.PAckV1 {
				ap, err := proto.ParseAckPayload(plain)
				if err != nil {
					continue
				}
				in.Ack = ap
			} else {
				cp, err := proto.ParseControlPayload(plain)
				if err != nil {
					continue
				}
				in.Payload = cp
			}
			_ = layer.HandleInbound(in)
		}
	}()

	// Initial server-side handshake.
	if err := runServerHandshake(initialLayer, 0, true); err != nil {
		return err
	}

	<-ctx.Done()
	<-readerDone
	return ctx.Err()
}

// runServerWithRESTART completes a handshake and then immediately writes a
// RESTART,30,server-initiated reboot control message to the client.
func runServerWithRESTART(
	ctx context.Context,
	tr transport.PacketConn,
	wrap *tlscrypt.Wrapper,
	cert tls.Certificate,
	t *testing.T,
) error {
	t.Helper()
	tlsConn, err := minimalServerHandshake(ctx, tr, wrap, cert, t)
	if err != nil {
		return err
	}
	defer func() { _ = tlsConn.Close() }()
	// After PUSH_REPLY, send RESTART to trigger client-side disconnect.
	return control.WriteControlMessage(tlsConn, "RESTART,30,server-initiated reboot")
}

// runServerCapturingExit completes a handshake and then reads the next
// control message, which should be "EXIT" emitted by the client on its
// Close().
func runServerCapturingExit(
	ctx context.Context,
	tr transport.PacketConn,
	wrap *tlscrypt.Wrapper,
	cert tls.Certificate,
	gotExit chan<- string,
	t *testing.T,
) error {
	t.Helper()
	tlsConn, err := minimalServerHandshake(ctx, tr, wrap, cert, t)
	if err != nil {
		return err
	}
	defer func() { _ = tlsConn.Close() }()
	msg, err := control.ReadControlMessage(tlsConn)
	if err != nil {
		return err
	}
	gotExit <- msg
	return nil
}

// minimalServerHandshake runs the server-side initial handshake (hard reset
// → TLS → KEY_METHOD 2 → PUSH_REPLY) and returns the open TLS conn for
// further control-channel reads/writes. Shared scaffolding for tests that
// exercise post-handshake server behaviour.
func minimalServerHandshake(
	ctx context.Context,
	tr transport.PacketConn,
	wrap *tlscrypt.Wrapper,
	cert tls.Certificate,
	t *testing.T,
) (*tls.Conn, error) {
	t.Helper()
	layer := reliable.New(reliable.Config{LocalSessionID: 0xDEADBEEFCAFE})

	pumpCtx, pumpCancel := context.WithCancel(ctx)
	go func() {
		<-pumpCtx.Done()
	}()
	_ = pumpCancel // released by ctx cascade

	// Reader: control packets only — this server doesn't echo data.
	go func() {
		for {
			pkt, err := tr.ReadPacket(pumpCtx)
			if err != nil {
				return
			}
			if len(pkt) < 1 {
				continue
			}
			opcode, kid := proto.UnpackOpcodeKID(pkt[0])
			if opcode.IsData() {
				continue
			}
			opcodeKID, sid, _, plain, err := wrap.Unwrap(pkt)
			if err != nil {
				continue
			}
			_ = opcodeKID
			in := reliable.InPacket{Opcode: opcode, KeyID: kid, SessionID: sid}
			if opcode == proto.PAckV1 {
				ap, err := proto.ParseAckPayload(plain)
				if err != nil {
					continue
				}
				in.Ack = ap
			} else {
				cp, err := proto.ParseControlPayload(plain)
				if err != nil {
					continue
				}
				in.Payload = cp
			}
			_ = layer.HandleInbound(in)
		}
	}()

	// Writer.
	go func() {
		for {
			select {
			case <-pumpCtx.Done():
				return
			case out, ok := <-layer.Outbound():
				if !ok {
					return
				}
				var body []byte
				var err error
				if out.IsAck() {
					body, err = proto.MarshalAckPayload(out.Ack)
				} else {
					body, err = proto.MarshalControlPayload(out.Payload)
				}
				if err != nil {
					return
				}
				wrapped := wrap.Wrap(proto.PackOpcodeKID(out.Opcode, out.KeyID), out.SessionID, body)
				if err := tr.WritePacket(pumpCtx, wrapped); err != nil {
					return
				}
			}
		}
	}()

	// Ticker.
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-pumpCtx.Done():
				return
			case <-ticker.C:
				if err := layer.Tick(); err != nil {
					return
				}
			}
		}
	}()

	if err := layer.SendHardReset(proto.PControlHardResetServerV2); err != nil {
		return nil, err
	}

	adapter := reliable.NewAdapter(layer, tr.LocalAddr(), tr.RemoteAddr())
	tlsConn := tls.Server(adapter, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if _, err := control.ReadKeyMethod2(tlsConn, false, false); err != nil {
		return nil, err
	}
	serverKM := proto.KeyMethod2{
		IsServer: true,
		Options:  "V4,dev-type tun,cipher AES-256-GCM,auth SHA256,key-method 2,tls-server",
		PeerInfo: "IV_VER=2.6.0\n",
	}
	_, _ = rand.Read(serverKM.Random1[:])
	_, _ = rand.Read(serverKM.Random2[:])
	b, _ := proto.MarshalKeyMethod2(serverKM)
	if _, err := tlsConn.Write(b); err != nil {
		return nil, err
	}
	if _, err := control.ReadControlMessage(tlsConn); err != nil {
		return nil, err
	}
	pushReply := "PUSH_REPLY,ifconfig 10.8.0.6 255.255.255.0,topology subnet,peer-id 1,cipher AES-256-GCM,tun-mtu 1500,ping 10,ping-restart 60"
	if err := control.WriteControlMessage(tlsConn, pushReply); err != nil {
		return nil, err
	}
	return tlsConn, nil
}

func genSelfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ovpn-server"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return cert, pool
}
