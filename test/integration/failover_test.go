// SPDX-License-Identifier: MPL-2.0

//go:build integration

package integration_test

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn"
)

// closedTCPAddr returns a loopback TCP address nothing listens on, so a dial
// is refused immediately — a deterministic "endpoint unavailable".
func closedTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release port: %v", err)
	}
	return addr
}

// udpRelay forwards UDP between one client and target on a loopback port, and
// can be killed to simulate that endpoint going away.
type udpRelay struct {
	front, back *net.UDPConn
	once        sync.Once
}

func newUDPRelay(t *testing.T, target string) *udpRelay {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	taddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatalf("resolve %s: %v", target, err)
	}
	back, err := net.DialUDP("udp", nil, taddr)
	if err != nil {
		t.Fatalf("relay dial %s: %v", target, err)
	}
	r := &udpRelay{front: front, back: back}
	t.Cleanup(r.Close)

	var client atomic.Pointer[net.UDPAddr]
	go func() { // client → server
		buf := make([]byte, 65535)
		for {
			n, ca, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			client.Store(ca)
			_, _ = back.Write(buf[:n])
		}
	}()
	go func() { // server → client
		buf := make([]byte, 65535)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			if ca := client.Load(); ca != nil {
				_, _ = front.WriteToUDP(buf[:n], ca)
			}
		}
	}()
	return r
}

func (r *udpRelay) Addr() string { return r.front.LocalAddr().String() }

func (r *udpRelay) Close() {
	r.once.Do(func() {
		_ = r.front.Close()
		_ = r.back.Close()
	})
}

// TestRealDialFailsOverToHealthyEndpoint: the first endpoint (a TCP port with
// nothing behind it) refuses; Dial must move on to the real server, honouring
// the second endpoint's own protocol (udp after tcp), and the tunnel must
// carry traffic.
func TestRealDialFailsOverToHealthyEndpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	dead := openvpn.Endpoint{Network: "tcp", RemoteAddr: closedTCPAddr(t)}
	live := openvpn.Endpoint{Network: "udp", RemoteAddr: serverAddr}
	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Endpoints:              []openvpn.Endpoint{dead, live},
		EndpointAttemptTimeout: 10 * time.Second,
		TLSConfig:              loadTLSConfig(t),
		TLSCryptV1:             loadTLSCrypt(t),
	})
	if err != nil {
		t.Fatalf("Dial with a dead first endpoint: %v", err)
	}
	defer func() { _ = cli.Close() }()

	if got := cli.Endpoint(); got != live {
		t.Fatalf("connected via %v, want the healthy endpoint %v", got, live)
	}
	pr := cli.PushedOptions()
	if !roundTripPing(t, cli.Tunnel(), pr, 1, 5*time.Second) {
		t.Fatal("no ICMP reply over the failed-over tunnel")
	}
}

// TestRealDialAllEndpointsDead: with nowhere to connect, Dial reports every
// endpoint's failure instead of hanging or panicking.
func TestRealDialAllEndpointsDead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	_, err := openvpn.Dial(ctx, &openvpn.Config{
		Endpoints: []openvpn.Endpoint{
			{Network: "tcp", RemoteAddr: closedTCPAddr(t)},
			{Network: "tcp", RemoteAddr: closedTCPAddr(t)},
		},
		EndpointAttemptTimeout: 5 * time.Second,
		TLSConfig:              loadTLSConfig(t),
		TLSCryptV1:             loadTLSCrypt(t),
	})
	if err == nil {
		t.Fatal("Dial succeeded with every endpoint dead")
	}
	t.Logf("aggregated error: %v", err)
}

// TestRealReconnectFailsOverToNextEndpoint: the session comes up through a
// relay (endpoint A); the relay then dies, as a gateway removed by the
// provider would, and a forced restart must reconnect through endpoint B —
// the transport-level-failure case — and the tunnel must work again.
func TestRealReconnectFailsOverToNextEndpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	relay := newUDPRelay(t, serverAddr)
	a := openvpn.Endpoint{Network: "udp", RemoteAddr: relay.Addr()}
	b := openvpn.Endpoint{Network: "udp", RemoteAddr: serverAddr}
	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Endpoints:              []openvpn.Endpoint{a, b},
		EndpointAttemptTimeout: 5 * time.Second,
		AutoReconnect:          true,
		ReconnectMaxAttempts:   3,
		TLSConfig:              loadTLSConfig(t),
		TLSCryptV1:             loadTLSCrypt(t),
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = cli.Close() }()
	if got := cli.Endpoint(); got != a {
		t.Fatalf("initial endpoint = %v, want %v (the first in the list)", got, a)
	}

	relay.Close() // endpoint A is gone
	cli.RequestRestart("integration test: endpoint A died")

	deadline := time.Now().Add(40 * time.Second)
	for cli.Endpoint() != b {
		if time.Now().After(deadline) {
			t.Fatalf("still on %v after 40s, want failover to %v", cli.Endpoint(), b)
		}
		time.Sleep(200 * time.Millisecond)
	}

	pr := cli.PushedOptions()
	if !roundTripPing(t, cli.Tunnel(), pr, 2, 10*time.Second) {
		t.Fatal("no ICMP reply after failing over to the second endpoint")
	}
}
