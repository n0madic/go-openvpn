// SPDX-License-Identifier: MPL-2.0

//go:build integration

package main

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn/pkg/netstack"
)

// TestRealReconnectUnderLoadKeepsStackUsable is the end-to-end reproducer for
// the "DNS-over-tunnel failed until restart" half of issue #14. When the
// session dies while gVisor is sending, the reconnect is driven from inside
// Tunnel.Write with a gVisor endpoint lock held; the stack's reconnect hook
// must not run on that goroutine, or it deadlocks and no dial ever completes
// again even though the new session is up.
func TestRealReconnectUnderLoadKeepsStackUsable(t *testing.T) {
	const (
		restarts    = 5
		writers     = 8
		dialTimeout = 10 * time.Second
	)

	cli := dialDockerReconnect(t)
	defer func() { _ = cli.Close() }()
	ns, err := netstack.New(cli)
	if err != nil {
		t.Fatalf("netstack.New: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for ctx.Err() == nil {
				dctx, dcancel := context.WithTimeout(ctx, dialTimeout)
				conn, err := ns.DialContext(dctx, "tcp", echoTarget)
				dcancel()
				if err != nil {
					continue // expected while a reconnect is in flight
				}
				go func() { _, _ = io.Copy(io.Discard, conn) }()
				buf := make([]byte, 16<<10)
				for ctx.Err() == nil {
					if _, err := conn.Write(buf); err != nil {
						break
					}
				}
				_ = conn.Close()
			}
		})
	}
	stopped := make(chan struct{})
	defer func() {
		cancel()
		go func() {
			_ = ns.Close()
			wg.Wait()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(dialTimeout):
			t.Error("netstack did not shut down")
		}
	}()

	for i := range restarts {
		time.Sleep(500 * time.Millisecond) // let the writers saturate the tunnel
		before := cli.Stats().Reconnects
		cli.RequestRestart("integration test")
		deadline := time.Now().Add(dialTimeout)
		for cli.Stats().Reconnects == before {
			if time.Now().After(deadline) {
				t.Fatalf("restart %d: no reconnect within %v", i, dialTimeout)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := echoUDPWithRetry(ns, deadline.Add(dialTimeout)); err != nil {
			t.Fatalf("restart %d: stack unusable after a successful reconnect: %v", i, err)
		}
	}
}

// echoUDPWithRetry round-trips a datagram through the stack, retrying until
// deadline. Each attempt runs on its own goroutine because a wedged stack
// blocks DialContext past its context.
func echoUDPWithRetry(ns *netstack.Net, deadline time.Time) error {
	const attemptTimeout = time.Second
	var lastErr error
	for time.Now().Before(deadline) {
		done := make(chan error, 1)
		go func() { done <- echoUDP(ns, attemptTimeout) }()
		select {
		case lastErr = <-done:
			if lastErr == nil {
				return nil
			}
		case <-time.After(2 * attemptTimeout):
			lastErr = context.DeadlineExceeded
		}
	}
	return lastErr
}

func echoUDP(ns *netstack.Net, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var conn net.Conn
	conn, err := ns.DialContext(ctx, "udp", echoTarget)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		return err
	}
	_, err = conn.Read(make([]byte, 16))
	return err
}
