// SPDX-License-Identifier: MPL-2.0

//go:build integration

package integration_test

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn"
)

// tcpServerAddr is the TCP server that renegotiates on its own every few
// seconds (server-tcp.conf, reneg-sec 5). tcp27ServerAddr is the OpenVPN 2.7
// server that refuses early client rekeys (server-tcp-27.conf, hand-window 10).
const (
	tcpServerAddr   = "127.0.0.1:1198"
	tcp27ServerAddr = "127.0.0.1:1199"
)

// msgCounter is a slog.Handler that counts records with one exact message.
type msgCounter struct {
	msg   string
	count atomic.Int32
}

func (h *msgCounter) Enabled(context.Context, slog.Level) bool { return true }
func (h *msgCounter) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *msgCounter) WithGroup(string) slog.Handler            { return h }
func (h *msgCounter) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.count.Add(1)
	}
	return nil
}

// TestRealTCPServerInitiatedRekey is the reproducer for issue #14: over TCP the
// server drops the client ("TLS ERROR: local/remote key IDs out of sync",
// "Fatal TLS error (check_tls_errors_co)") when any control packet arrives on
// the old key-id after a soft reset. AutoReconnect is off, so a dropped
// connection surfaces as a tunnel error instead of being papered over.
func TestRealTCPServerInitiatedRekey(t *testing.T) {
	const wantRekeys = 3

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rekeys := &msgCounter{msg: "rekey complete"}
	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Network:    "tcp",
		RemoteAddr: tcpServerAddr,
		TLSConfig:  loadTLSConfig(t),
		TLSCryptV1: loadTLSCrypt(t),
		Logger:     slog.New(rekeys),
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = cli.Close() }()

	// Keep traffic flowing across the rekeys; a server-side disconnect turns the
	// next write into an error.
	pings := startPings(t, cli.Tunnel(), cli.PushedOptions())
	for rekeys.count.Load() < wantRekeys {
		if ctx.Err() != nil {
			t.Fatalf("only %d of %d rekeys completed", rekeys.count.Load(), wantRekeys)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The old key's teardown trails "rekey complete" by one round trip; give a
	// fatal server reaction time to arrive.
	time.Sleep(time.Second)
	pings.checkNoLoss()
}

// TestRealTCPRefusedRekey verifies that a rekey the server refuses does no
// harm. OpenVPN 2.7.10+ ignores a SOFT_RESET that comes too soon after the
// previous key exchange and stays on the old key-id. Anything we send on the new
// one before our SOFT_RESET is acknowledged is then an "out of sync" error, and
// over TCP the server drops the client for it.
func TestRealTCPRefusedRekey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Network:    "tcp",
		RemoteAddr: tcp27ServerAddr,
		TLSConfig:  loadTLSConfig(t),
		TLSCryptV1: loadTLSCrypt(t),
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = cli.Close() }()
	pings := startPings(t, cli.Tunnel(), cli.PushedOptions())

	early, cancelEarly := context.WithTimeout(ctx, 3*time.Second)
	defer cancelEarly()
	if err := cli.Rekey(early); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("early Rekey: got %v, want the server to refuse it until the deadline", err)
	}
	// The next attempt keeps asking until the server's window has passed.
	if err := cli.Rekey(ctx); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	time.Sleep(time.Second)
	pings.checkNoLoss()
}

// TestRealTCPBackToBackRekey verifies that a rekey may follow a key exchange at
// once. The server accepts a SOFT_RESET only after it has the last ACK of the
// previous exchange. If the ACK comes later or not at all, the SOFT_RESET is an
// "out of sync" error, and over TCP the server drops the client for it.
func TestRealTCPBackToBackRekey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Network:    "tcp",
		RemoteAddr: tcpServerAddr,
		TLSConfig:  loadTLSConfig(t),
		TLSCryptV1: loadTLSCrypt(t),
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = cli.Close() }()
	pings := startPings(t, cli.Tunnel(), cli.PushedOptions())

	for i := range 5 {
		if err := cli.Rekey(ctx); err != nil {
			t.Fatalf("rekey %d: %v", i, err)
		}
	}
	time.Sleep(time.Second)
	pings.checkNoLoss()
}
