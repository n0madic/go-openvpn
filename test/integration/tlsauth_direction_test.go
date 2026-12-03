// SPDX-License-Identifier: MPL-2.0

//go:build integration

package integration_test

import (
	"context"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn"
)

// tlsAuthNormalServerAddr is the tls-auth server configured with
// key-direction 1 (Inverse), which pairs with a client using key-direction 0
// (Normal). The standard server on tlsAuthServerAddr is key-direction 0 and
// pairs with the default client orientation (Inverse).
const tlsAuthNormalServerAddr = "127.0.0.1:1197"

// tlsAuthDirCfg builds a tls-auth client Config for addr with the given key
// orientation. set=false leaves KeyDirectionSet off, i.e. "no explicit
// direction" (the historical Inverse default).
func tlsAuthDirCfg(tb testing.TB, addr string, dir int, set bool) *openvpn.Config {
	tb.Helper()
	return &openvpn.Config{
		Network:         "udp",
		RemoteAddr:      addr,
		TLSConfig:       loadTLSConfig(tb),
		TLSAuth:         loadTLSAuth(tb),
		KeyDirection:    dir,
		KeyDirectionSet: set,
	}
}

// TestRealTLSAuthKeyDirectionNormal proves an explicit client key-direction 0
// (Normal) works against a real server that expects it: the server is
// configured with key-direction 1, so a client stuck on the old hardcoded
// Inverse orientation could never complete the control-channel handshake.
func TestRealTLSAuthKeyDirectionNormal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, err := openvpn.Dial(ctx, tlsAuthDirCfg(t, tlsAuthNormalServerAddr, 0, true))
	if err != nil {
		t.Fatalf("Dial with key-direction 0 against a key-direction 1 server: %v", err)
	}
	defer func() { _ = cli.Close() }()

	pr := cli.PushedOptions()
	if !pr.LocalIP.Is4() || !pr.Gateway.Is4() {
		t.Skipf("non-IPv4 push reply (%s → %s) — skipping ICMP", pr.LocalIP, pr.Gateway)
	}
	if !roundTripPing(t, cli.Tunnel(), pr, 1, 5*time.Second) {
		t.Fatal("no ICMP reply over the key-direction 0 tunnel")
	}
}

// TestRealTLSAuthKeyDirectionMismatchFails is the negative control: with the
// wrong orientation the server's HMAC check drops every packet, so Dial must
// fail. Together with the positive tests it shows the direction is actually
// honoured, not ignored — if both orientations "worked", one of these would
// pass vacuously.
func TestRealTLSAuthKeyDirectionMismatchFails(t *testing.T) {
	cases := []struct {
		name string
		addr string
		dir  int
		set  bool
	}{
		{"explicit Normal vs server-0 (wants Inverse)", tlsAuthServerAddr, 0, true},
		{"explicit Inverse vs server-1 (wants Normal)", tlsAuthNormalServerAddr, 1, true},
		{"default (unset, Inverse) vs server-1 (wants Normal)", tlsAuthNormalServerAddr, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			cfg := tlsAuthDirCfg(t, tc.addr, tc.dir, tc.set)
			cfg.HandshakeTimeout = 3 * time.Second
			cli, err := openvpn.Dial(ctx, cfg)
			if err == nil {
				_ = cli.Close()
				t.Fatal("Dial succeeded with a mismatched tls-auth key orientation")
			}
			t.Logf("failed as expected: %v", err)
		})
	}
}
