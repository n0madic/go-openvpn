// SPDX-License-Identifier: MPL-2.0

//go:build integration

package integration_test

import (
	"context"
	"encoding/binary"
	"errors"
	"os/exec"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn/internal/session"
)

// serverRoute changes a route on the primary server.
func serverRoute(t *testing.T, args ...string) {
	t.Helper()
	args = append([]string{"exec", "go-openvpn-test-server", "ip", "route"}, args...)
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker %v: %v: %s", args, err, out)
	}
}

// TestRealProbeFindsDeadTunnel sends nothing but one-way UDP. As long as the
// tunnel works, the session must last although nothing ever comes back. Once the
// server drops everything for the client except its own PINGs, the session has to
// be replaced. It uses the internal package for a shorter threshold than 60s.
func TestRealProbeFindsDeadTunnel(t *testing.T) {
	const (
		threshold = 12 * time.Second
		// Without an answer probeWatch would give up by then: it starts to probe
		// at half the threshold and wants ten unanswered rounds.
		giveUp = 18 * time.Second
	)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Where the UDP goes: the server drops it without a word.
	const sink = "198.51.100.0/24"
	serverRoute(t, "replace", "blackhole", sink)
	t.Cleanup(func() { serverRoute(t, "del", "blackhole", sink) })

	sess, err := session.Dial(ctx, session.Config{
		Network:                    "udp",
		RemoteAddr:                 serverAddr,
		TLSConfig:                  loadTLSConfig(t),
		TLSCryptV1:                 loadTLSCrypt(t),
		DataPathProbe:              true,
		DataActivityStuckThreshold: threshold,
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = sess.Close() }()
	local := sess.PushReply().LocalIP

	udp := make([]byte, 20+8+100)
	udp[0], udp[8], udp[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(udp[2:], uint16(len(udp)))
	copy(udp[12:], local.AsSlice())
	copy(udp[16:], []byte{198, 51, 100, 7})
	binary.BigEndian.PutUint16(udp[10:], inetChecksum(udp[:20]))
	binary.BigEndian.PutUint16(udp[22:], 443)
	binary.BigEndian.PutUint16(udp[24:], uint16(len(udp)-20))
	go func() {
		for ctx.Err() == nil {
			if _, err := sess.Write(udp); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()

	ended := make(chan error, 1)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, err := sess.Read(buf)
			if err != nil {
				ended <- err
				return
			}
			if n >= 20 && buf[0]>>4 == 4 && buf[9] == 1 {
				t.Errorf("the user got an answer to a probe: % x", buf[:n])
			}
		}
	}()

	select {
	case err := <-ended:
		t.Fatalf("the healthy session ended: %v", err)
	case <-time.After(giveUp):
	}

	route := local.String() + "/32"
	serverRoute(t, "add", "blackhole", route)
	t.Cleanup(func() { serverRoute(t, "del", "blackhole", route) })
	pings := sess.Stats().PingIn
	broken := time.Now()
	select {
	case err := <-ended:
		var re *session.RestartError
		if !errors.As(err, &re) || re.Reason != "data-activity stuck" {
			t.Fatalf("got %v, want a RestartError of the watchdog", err)
		}
		t.Logf("noticed after %s, with %d server PINGs since", time.Since(broken).Round(time.Second), sess.Stats().PingIn-pings)
	case <-time.After(giveUp + 2*time.Second):
		t.Fatal("the dead tunnel was not noticed")
	}
}
