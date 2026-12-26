// SPDX-License-Identifier: MPL-2.0

package openvpn

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn/internal/proto"
	"github.com/n0madic/go-openvpn/internal/session"
)

// TestOnReconnectDispatch verifies that all registered callbacks fire, in
// order, with the supplied PushReply when fireOnReconnect runs.
func TestOnReconnectDispatch(t *testing.T) {
	t.Parallel()

	c := &Client{}
	var (
		mu      sync.Mutex
		gotIPs  []netip.Addr
		order   []int
		hookIdx int
	)
	for i := range 3 {
		idx := i
		c.OnReconnect(func(pr PushReply) {
			mu.Lock()
			gotIPs = append(gotIPs, pr.LocalIP)
			order = append(order, idx)
			mu.Unlock()
		})
		hookIdx++
	}

	want := netip.MustParseAddr("10.0.0.7")
	c.FireOnReconnect(PushReply{LocalIP: want})

	mu.Lock()
	defer mu.Unlock()
	if len(gotIPs) != 3 {
		t.Fatalf("got %d invocations, want 3", len(gotIPs))
	}
	for i, ip := range gotIPs {
		if ip != want {
			t.Errorf("hook %d: got %v, want %v", i, ip, want)
		}
		if order[i] != i {
			t.Errorf("hook %d fired at position %d, want %d", i, order[i], i)
		}
	}
}

// TestClientStatsAccumulate verifies that Client.Stats() reports the
// running cumulative total across simulated reconnects. Drives the
// internal foldStatsLocked accumulator directly so we don't need a
// real handshake to exercise the math.
func TestClientStatsAccumulate(t *testing.T) {
	t.Parallel()
	c := &Client{}

	// Initial state: everything zero, including Reconnects.
	if got := c.Stats(); got.Forwarded != 0 || got.Reconnects != 0 {
		t.Fatalf("initial Stats = %+v, want zero", got)
	}

	c.statsMu.Lock()
	c.foldStatsLocked(session.Stats{Forwarded: 100, DroppedFull: 5, PingIn: 20})
	c.cumStats.Reconnects++
	c.foldStatsLocked(session.Stats{Forwarded: 200, DroppedFull: 3, OpenFailed: 2})
	c.cumStats.Reconnects++
	c.statsMu.Unlock()

	got := c.Stats()
	if got.Forwarded != 300 {
		t.Errorf("Forwarded = %d, want 300", got.Forwarded)
	}
	if got.DroppedFull != 8 {
		t.Errorf("DroppedFull = %d, want 8", got.DroppedFull)
	}
	if got.PingIn != 20 {
		t.Errorf("PingIn = %d, want 20", got.PingIn)
	}
	if got.OpenFailed != 2 {
		t.Errorf("OpenFailed = %d, want 2", got.OpenFailed)
	}
	if got.Reconnects != 2 {
		t.Errorf("Reconnects = %d, want 2", got.Reconnects)
	}
	// No active session, so timestamps stay zero.
	if !got.LastInbound.IsZero() || !got.LastDataInbound.IsZero() || !got.LastUserOutbound.IsZero() {
		t.Errorf("timestamps should be zero when no session is active: %+v", got)
	}
}

// TestAbsorbStatsLockedNilNoOp confirms that the initial-dial case
// (no previous session to absorb) doesn't trip over a nil pointer.
func TestAbsorbStatsLockedNilNoOp(t *testing.T) {
	t.Parallel()
	c := &Client{}
	c.statsMu.Lock()
	c.absorbStatsLocked(nil)
	c.statsMu.Unlock()
	if got := c.Stats(); got.Forwarded != 0 {
		t.Errorf("absorbStatsLocked(nil) modified counters: %+v", got)
	}
}

// TestOnReconnectNilSkip verifies that registering nil is silently dropped
// (we don't want fireOnReconnect to panic dereferencing a nil entry).
func TestOnReconnectNilSkip(t *testing.T) {
	t.Parallel()

	c := &Client{}
	c.OnReconnect(nil) // must not be added
	c.OnReconnect(nil)

	// fireOnReconnect must not panic with no real hooks installed.
	c.FireOnReconnect(PushReply{})
}

// TestDecideStallSurrender pins down the pure surrender-policy logic so
// every edge case is covered without a live session. The columns line up
// with the conditions documented on decideStallSurrender.
func TestDecideStallSurrender(t *testing.T) {
	t.Parallel()

	stall := &session.RestartError{Reason: stallRestartReason}
	otherRestart := &session.RestartError{Reason: "ping-restart timeout"}
	plainErr := errors.New("plain non-RestartError")

	tests := []struct {
		name          string
		lifetime      time.Duration
		closeErr      error
		counter       int32
		maxStalls     int
		threshold     time.Duration
		wantCounter   int32
		wantSurrender bool
	}{
		{
			name:        "feature disabled (maxStalls=0) never surrenders",
			lifetime:    5 * time.Second,
			closeErr:    stall,
			counter:     99,
			maxStalls:   0,
			threshold:   60 * time.Second,
			wantCounter: 0,
		},
		{
			name:        "non-RestartError resets counter",
			lifetime:    5 * time.Second,
			closeErr:    plainErr,
			counter:     2,
			maxStalls:   3,
			threshold:   60 * time.Second,
			wantCounter: 0,
		},
		{
			name:        "different RestartError reason resets counter",
			lifetime:    5 * time.Second,
			closeErr:    otherRestart,
			counter:     2,
			maxStalls:   3,
			threshold:   60 * time.Second,
			wantCounter: 0,
		},
		{
			name:        "long-lived session resets counter even on stall",
			lifetime:    5 * time.Minute,
			closeErr:    stall,
			counter:     2,
			maxStalls:   3,
			threshold:   60 * time.Second,
			wantCounter: 0,
		},
		{
			name:        "lifetime exactly threshold counts as long-lived",
			lifetime:    60 * time.Second,
			closeErr:    stall,
			counter:     2,
			maxStalls:   3,
			threshold:   60 * time.Second,
			wantCounter: 0,
		},
		{
			name:        "short stall below limit increments without surrender",
			lifetime:    20 * time.Second,
			closeErr:    stall,
			counter:     1,
			maxStalls:   3,
			threshold:   60 * time.Second,
			wantCounter: 2,
		},
		{
			name:          "short stall reaching limit surrenders",
			lifetime:      20 * time.Second,
			closeErr:      stall,
			counter:       2,
			maxStalls:     3,
			threshold:     60 * time.Second,
			wantCounter:   3,
			wantSurrender: true,
		},
		{
			name:          "maxStalls=1 surrenders on the first short stall",
			lifetime:      1 * time.Second,
			closeErr:      stall,
			counter:       0,
			maxStalls:     1,
			threshold:     60 * time.Second,
			wantCounter:   1,
			wantSurrender: true,
		},
		{
			name:        "zero threshold uses the package default (60s)",
			lifetime:    30 * time.Second,
			closeErr:    stall,
			counter:     0,
			maxStalls:   3,
			threshold:   0,
			wantCounter: 1,
		},
		{
			name:        "zero threshold + lifetime ≥ default resets",
			lifetime:    65 * time.Second,
			closeErr:    stall,
			counter:     2,
			maxStalls:   3,
			threshold:   0,
			wantCounter: 0,
		},
		{
			name:        "nil closeErr resets counter (clean close)",
			lifetime:    5 * time.Second,
			closeErr:    nil,
			counter:     2,
			maxStalls:   3,
			threshold:   60 * time.Second,
			wantCounter: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, surrender := decideStallSurrender(
				tc.lifetime, tc.closeErr, tc.counter, tc.maxStalls, tc.threshold,
			)
			if got != tc.wantCounter || surrender != tc.wantSurrender {
				t.Errorf("decideStallSurrender(life=%v, counter=%d, max=%d, thresh=%v) = (%d, %v), want (%d, %v)",
					tc.lifetime, tc.counter, tc.maxStalls, tc.threshold,
					got, surrender, tc.wantCounter, tc.wantSurrender)
			}
		})
	}
}

// TestPeerForRemoteIPv6Fallback verifies that on an IPv6-only PUSH_REPLY (no
// ifconfig, only ifconfig-ipv6) peerForRemote falls back to the v6 peer
// instead of an invalid address — the input to RemoteAddr's non-nil guarantee.
func TestPeerForRemoteIPv6Fallback(t *testing.T) {
	t.Parallel()
	v6 := netip.MustParseAddr("2001:db8::1")
	pr := proto.PushReply{RemoteIP6: v6} // no Gateway / RemoteIP / LocalIP
	if got := peerForRemote(pr); got != v6 {
		t.Fatalf("peerForRemote v6-only = %v, want %v", got, v6)
	}

	// IPv4 gateway still wins when present.
	gw := netip.MustParseAddr("10.8.0.1")
	pr4 := proto.PushReply{Gateway: gw, RemoteIP6: v6}
	if got := peerForRemote(pr4); got != gw {
		t.Fatalf("peerForRemote = %v, want gateway %v", got, gw)
	}
}

// TestIPAddrZeroRenders confirms a zero ipAddr — the non-nil net.Addr that
// LocalAddr/RemoteAddr return as a last resort instead of a nil interface —
// renders without panicking (a nil interface would panic in generic callers
// that call .String()).
func TestIPAddrZeroRenders(t *testing.T) {
	t.Parallel()
	a := &ipAddr{}
	_ = a.String() // must not panic
	if a.Network() != "ovpn-tun" {
		t.Errorf("Network()=%q, want ovpn-tun", a.Network())
	}
}

// TestFireHooksForSkipsSupersededAndClosed verifies that the internal
// reconnect dispatch only delivers a session's PushReply while that
// session is still the active one and the Client is open — so a slow
// dispatch for an already-superseded session can never overwrite the
// fresher values delivered by the reconnect that replaced it.
func TestFireHooksForSkipsSupersededAndClosed(t *testing.T) {
	t.Parallel()

	oldS, newS := &session.Session{}, &session.Session{}
	c := &Client{s: newS}
	var calls int
	c.OnReconnect(func(PushReply) { calls++ })

	c.fireHooksFor(oldS)
	if calls != 0 {
		t.Fatalf("superseded session dispatched hooks: calls=%d, want 0", calls)
	}
	c.fireHooksFor(newS)
	if calls != 1 {
		t.Fatalf("active session: calls=%d, want 1", calls)
	}
	c.closed.Store(true)
	c.fireHooksFor(newS)
	if calls != 1 {
		t.Fatalf("closed client dispatched hooks: calls=%d, want 1", calls)
	}
}

// TestReconnectRunsHooksOffCallerGoroutine verifies that a reconnect driven by
// Tunnel Read/Write does not run OnReconnect hooks on the I/O caller's
// goroutine. gVisor calls Tunnel.Write with a TCP endpoint lock held, and the
// netstack hook closes that very endpoint: run inline, it self-deadlocks and
// every later dial blocks behind it (issue #14).
func TestReconnectRunsHooksOffCallerGoroutine(t *testing.T) {
	t.Parallel()

	c := reconnectClient(t, &Config{}, []Endpoint{epA}, &scriptedDialer{})
	var endpointLock sync.Mutex
	hookRan := make(chan struct{})
	c.OnReconnect(func(PushReply) {
		endpointLock.Lock()
		defer endpointLock.Unlock()
		close(hookRan)
	})

	reconnected := make(chan error, 1)
	go func() {
		endpointLock.Lock()
		defer endpointLock.Unlock()
		reconnected <- c.reconnect(context.Background(), nil, 0)
	}()

	select {
	case err := <-reconnected:
		if err != nil {
			t.Fatalf("reconnect: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reconnect deadlocked on a hook that needs a lock held by the I/O caller")
	}
	select {
	case <-hookRan:
	case <-time.After(5 * time.Second):
		t.Fatal("OnReconnect hook never ran")
	}
}

// testPushReplyText is a dual-stack PUSH_REPLY with two entries in every
// slice-valued option, so a mutation test has a distinct element to corrupt.
const testPushReplyText = "PUSH_REPLY,route 10.9.0.0 255.255.0.0,route 10.10.0.0 255.255.0.0," +
	"route-ipv6 2001:db8:1::/64,route-ipv6 2001:db8:2::/64," +
	"dhcp-option DNS 10.8.0.1,dhcp-option DNS 10.8.0.2," +
	"ifconfig 10.8.0.6 10.8.0.5,ifconfig-ipv6 fd00::2/64 fd00::1," +
	"tun-mtu 1500,cipher AES-256-GCM,peer-id 7,ping 10,ping-restart 60,topology net30"

func mustParseTestPushReply(t *testing.T) proto.PushReply {
	t.Helper()
	pr, err := proto.ParsePushReply(testPushReplyText)
	if err != nil {
		t.Fatalf("ParsePushReply: %v", err)
	}
	return pr
}

// TestPublicPushReplyProjection verifies that every field of the internal
// PUSH_REPLY — in particular the IPv4 point-to-point peer (RemoteIP) that the
// public type used to drop — reaches the public snapshot.
func TestPublicPushReplyProjection(t *testing.T) {
	t.Parallel()

	src := mustParseTestPushReply(t)
	got := publicPushReply(src)

	if want := netip.MustParseAddr("10.8.0.6"); got.LocalIP != want {
		t.Errorf("LocalIP = %v, want %v", got.LocalIP, want)
	}
	if want := netip.MustParseAddr("10.8.0.5"); got.RemoteIP != want {
		t.Errorf("RemoteIP = %v, want %v", got.RemoteIP, want)
	}
	if want := netip.MustParsePrefix("fd00::2/64"); got.LocalIP6 != want {
		t.Errorf("LocalIP6 = %v, want %v", got.LocalIP6, want)
	}
	if want := netip.MustParseAddr("fd00::1"); got.RemoteIP6 != want {
		t.Errorf("RemoteIP6 = %v, want %v", got.RemoteIP6, want)
	}
	if got.MTU != 1500 || got.Cipher != "AES-256-GCM" || got.PeerID != 7 ||
		got.PingInterval != 10*time.Second || got.PingRestart != 60*time.Second ||
		got.Topology != "net30" {
		t.Errorf("scalar fields not preserved: %+v", got)
	}
	if !slices.Equal(got.Routes, src.Routes) || !slices.Equal(got.Routes6, src.Routes6) ||
		!slices.Equal(got.DNS, src.DNS) {
		t.Errorf("slice fields differ from source: got %+v, src %+v", got, src)
	}
	if len(got.Routes) != 2 || len(got.Routes6) != 2 || len(got.DNS) != 2 {
		t.Errorf("fixture should yield 2 entries per slice, got %d/%d/%d",
			len(got.Routes), len(got.Routes6), len(got.DNS))
	}
}

// TestPublicPushReplyPreservesNilSlices verifies that absent options stay nil
// (not empty non-nil slices), so callers can keep telling "not pushed" apart
// from "pushed empty".
func TestPublicPushReplyPreservesNilSlices(t *testing.T) {
	t.Parallel()

	got := publicPushReply(proto.PushReply{})
	if got.Routes != nil || got.Routes6 != nil || got.DNS != nil {
		t.Fatalf("nil source slices became non-nil: Routes=%#v Routes6=%#v DNS=%#v",
			got.Routes, got.Routes6, got.DNS)
	}
}

// TestPublicPushReplyDetachedFromSource verifies that mutating any slice of a
// returned snapshot leaves the internal (session-owned) value — and therefore
// every later snapshot — unchanged.
func TestPublicPushReplyDetachedFromSource(t *testing.T) {
	t.Parallel()

	src := mustParseTestPushReply(t)
	pristine := mustParseTestPushReply(t)

	snap := publicPushReply(src)
	snap.Routes[0] = netip.MustParsePrefix("192.0.2.0/24")
	snap.Routes6[0] = netip.MustParsePrefix("2001:db8:ffff::/48")
	snap.DNS[0] = netip.MustParseAddr("192.0.2.53")
	snap.Routes = append(snap.Routes[:1], snap.Routes[2:]...)

	if !slices.Equal(src.Routes, pristine.Routes) {
		t.Errorf("source Routes mutated: %v, want %v", src.Routes, pristine.Routes)
	}
	if !slices.Equal(src.Routes6, pristine.Routes6) {
		t.Errorf("source Routes6 mutated: %v, want %v", src.Routes6, pristine.Routes6)
	}
	if !slices.Equal(src.DNS, pristine.DNS) {
		t.Errorf("source DNS mutated: %v, want %v", src.DNS, pristine.DNS)
	}

	again := publicPushReply(src)
	if !slices.Equal(again.Routes, pristine.Routes) ||
		!slices.Equal(again.Routes6, pristine.Routes6) ||
		!slices.Equal(again.DNS, pristine.DNS) {
		t.Errorf("subsequent snapshot affected by earlier mutation: %+v", again)
	}
}

// TestFireOnReconnectIsolatesHooks verifies that a hook mutating its
// PushReply slices cannot change what the next hook, or the caller's own
// value, observes.
func TestFireOnReconnectIsolatesHooks(t *testing.T) {
	t.Parallel()

	dns := []netip.Addr{netip.MustParseAddr("10.8.0.1")}
	routes := []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")}
	routes6 := []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")}
	orig := PushReply{DNS: dns, Routes: routes, Routes6: routes6}

	c := &Client{}
	c.OnReconnect(func(pr PushReply) {
		pr.DNS[0] = netip.MustParseAddr("192.0.2.53")
		pr.Routes[0] = netip.MustParsePrefix("192.0.2.0/24")
		pr.Routes6[0] = netip.MustParsePrefix("2001:db8:ffff::/48")
	})
	var seen PushReply
	c.OnReconnect(func(pr PushReply) { seen = pr })

	c.FireOnReconnect(orig)

	if seen.DNS[0] != netip.MustParseAddr("10.8.0.1") ||
		seen.Routes[0] != netip.MustParsePrefix("10.9.0.0/16") ||
		seen.Routes6[0] != netip.MustParsePrefix("2001:db8:1::/64") {
		t.Errorf("second hook saw the first hook's mutations: %+v", seen)
	}
	if orig.DNS[0] != netip.MustParseAddr("10.8.0.1") ||
		orig.Routes[0] != netip.MustParsePrefix("10.9.0.0/16") ||
		orig.Routes6[0] != netip.MustParsePrefix("2001:db8:1::/64") {
		t.Errorf("caller's PushReply mutated by a hook: %+v", orig)
	}
}

func TestSessionCfgDataPathProbe(t *testing.T) {
	t.Parallel()
	for _, enable := range []bool{false, true} {
		if got := sessionCfg(&Config{DataPathProbe: enable}).DataPathProbe; got != enable {
			t.Errorf("DataPathProbe: %v becomes %v", enable, got)
		}
	}
}
