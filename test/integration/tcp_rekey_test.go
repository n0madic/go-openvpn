// SPDX-License-Identifier: MPL-2.0

//go:build integration

package integration_test

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn"
)

// tcpServerAddr is the TCP server that renegotiates on its own every few
// seconds (server-tcp.conf, reneg-sec 5).
const tcpServerAddr = "127.0.0.1:1198"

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

	rekeys := &msgCounter{msg: "rekey complete, switched outbound"}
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

	pr := cli.PushedOptions()
	conn := cli.Tunnel()
	ping := func(seq uint16) error {
		_, err := conn.Write(buildICMPEcho(pr.LocalIP.As4(), pr.Gateway.As4(), 0xBEEF, seq, []byte("tcp-rekey")))
		return err
	}

	// Keep traffic flowing across the rekeys; a server-side disconnect turns
	// the next write into an error.
	seq := uint16(1)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for rekeys.count.Load() < wantRekeys {
		select {
		case <-ctx.Done():
			t.Fatalf("only %d of %d rekeys completed", rekeys.count.Load(), wantRekeys)
		case <-ticker.C:
		}
		if err := ping(seq); err != nil {
			t.Fatalf("tunnel died after %d rekeys: %v", rekeys.count.Load(), err)
		}
		seq++
	}

	// The old key's teardown trails "rekey complete" by one round trip; give a
	// fatal server reaction time to arrive, then require a fresh reply.
	time.Sleep(time.Second)
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if err := ping(seq); err != nil {
		t.Fatalf("tunnel died after the last rekey: %v", err)
	}
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("no reply to the post-rekey ping: %v", err)
		}
		// Skip replies to the earlier pings still queued in the tunnel.
		if n >= 28 && buf[9] == 1 && buf[20] == 0 && uint16(buf[26])<<8|uint16(buf[27]) == seq {
			return
		}
	}
}
