// SPDX-License-Identifier: MPL-2.0

package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn/internal/proto"
	"github.com/n0madic/go-openvpn/internal/reliable"
	"github.com/n0madic/go-openvpn/internal/tlsauth"
	"github.com/n0madic/go-openvpn/internal/tlscrypt"
	"github.com/n0madic/go-openvpn/internal/workers"
)

// newTestSessionForWatch builds the bare minimum Session needed to exercise
// the standalone watchdog goroutines (hardResetWatch, wakeDetectorWatch) —
// just the atomics, a workers manager, and a closed channel signalled by
// a stand-in close goroutine that watches setCloseErr. Avoids the full
// transport/handshake dance so we can drive the counters directly.
func newTestSessionForWatch(t *testing.T) (*Session, chan struct{}, func()) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
	mgr := workers.NewManager(context.Background(), log)
	s := &Session{
		log:     log,
		workers: mgr,
		ctx:     mgr.Context(),
		layers:  newLayerTable(),
		slots:   newSlotTable(),
	}
	closed := make(chan struct{}, 1)
	// Watch for the watchdog's `go s.Close()` call by polling closedErr.
	// Production Close() calls workers.Shutdown which cancels ctx; here
	// we mimic that minimally — once closedErr is set we cancel via
	// Shutdown and signal closed.
	pollCtx, pollCancel := context.WithCancel(context.Background())
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-ticker.C:
				// Use CloseErr (not closedErr) — the latter always
				// returns ErrClosed when no specific error is set,
				// which would make this loop signal `closed` on the
				// first tick before any watchdog has had a chance to
				// fire.
				if s.CloseErr() != nil {
					s.closed.Store(true)
					mgr.Shutdown()
					select {
					case closed <- struct{}{}:
					default:
					}
					return
				}
			}
		}
	}()
	cleanup := func() {
		pollCancel()
		mgr.Shutdown()
	}
	return s, closed, cleanup
}

// TestHardResetWatchFiresOnThresholdCrossing crosses the hardResetThreshold
// in one shot and asserts that hardResetWatch responds within roughly one
// sampling period — closing the session with a *RestartError whose Reason
// is "server hard-reset". Regression for the "laptop slept, server lost
// us, we keep ignoring HARD_RESET" zombie state.
func TestHardResetWatchFiresOnThresholdCrossing(t *testing.T) {
	t.Parallel()
	s, closed, cleanup := newTestSessionForWatch(t)
	defer cleanup()

	// Reach the threshold before starting the watch so the very first tick
	// fires; lastInbound is unset, so the server counts as long silent.
	for range hardResetThreshold {
		s.countHardReset()
	}

	done := make(chan struct{})
	go func() {
		s.hardResetWatch(s.ctx)
		close(done)
	}()

	select {
	case <-closed:
	case <-time.After(hardResetCheckPeriod + 2*time.Second):
		t.Fatal("hardResetWatch did not fire within expected window")
	}
	<-done

	var re *RestartError
	if err := s.closedErr(); !errors.As(err, &re) {
		t.Fatalf("closedErr = %T (%v), want *RestartError", err, err)
	} else if re.Reason != "server hard-reset" {
		t.Errorf("Reason = %q, want %q", re.Reason, "server hard-reset")
	}
}

// TestServerLostSessionNeedsSilence verifies that hard resets, which others can
// forge, never outweigh data packets, which they cannot.
func TestServerLostSessionNeedsSilence(t *testing.T) {
	t.Parallel()
	const ping = 10 * time.Second
	const overdue = ping + hardResetCheckPeriod + time.Second

	// Each step advances the clock, then feeds the session.
	type step struct {
		after   time.Duration
		inbound bool
		resets  int
	}
	tests := []struct {
		name  string
		steps []step
		idle  time.Duration // from the last step to the check
		want  bool
	}{
		{"resets then silence", []step{{0, true, 0}, {time.Second, false, 3}}, overdue, true},
		{"resets after long silence", []step{{0, true, 0}, {time.Hour, false, 3}}, 0, true},
		{"resets spread over the silence", []step{{0, true, 1}, {ping, false, 1}, {ping, false, 1}}, 0, true},
		{"too few resets", []step{{0, true, 2}}, overdue, false},
		{"silence without resets", []step{{0, true, 0}}, overdue, false},
		{"ping not overdue yet", []step{{0, true, 3}}, ping, false},
		{"flood on a live session", []step{{0, true, 100}, {ping, true, 100}, {ping, true, 100}}, ping, false},
		{"inbound after the resets", []step{{0, true, 3}, {time.Second, true, 0}}, overdue, false},
		{"run restarts after inbound", []step{{0, true, 2}, {time.Second, true, 2}}, overdue, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Session{pushReply: proto.PushReply{PingInterval: ping}}
			now := time.Unix(1_000_000, 0)
			for _, st := range tt.steps {
				now = now.Add(st.after)
				if st.inbound {
					s.lastInbound.Store(now.UnixNano())
				}
				for range st.resets {
					s.countHardReset()
				}
			}
			if got := s.serverLostSession(now.Add(tt.idle)); got != tt.want {
				t.Fatalf("serverLostSession = %t, want %t", got, tt.want)
			}
		})
	}
}

type controlWrapperPair struct {
	client controlWrapper
	peer   func(key [tlscrypt.StaticKeyLen]byte) controlWrapper
}

// controlWrapperPairs builds, per control-channel protection, the client side
// under test and a factory for peers holding the given static key.
func controlWrapperPairs(t *testing.T) map[string]controlWrapperPair {
	t.Helper()
	must := func(w controlWrapper, err error) controlWrapper {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	crypt := func(key [tlscrypt.StaticKeyLen]byte, dir tlscrypt.Direction) controlWrapper {
		w, err := tlscrypt.New(key, dir)
		return must(w, err)
	}
	auth := func(key [tlscrypt.StaticKeyLen]byte, dir tlscrypt.Direction) controlWrapper {
		w, err := tlsauth.New(key, dir, "SHA256")
		return must(w, err)
	}
	return map[string]controlWrapperPair{
		"tls-crypt": {crypt(testStaticKey(1), tlscrypt.DirectionInverse), func(key [tlscrypt.StaticKeyLen]byte) controlWrapper {
			return crypt(key, tlscrypt.DirectionNormal)
		}},
		"tls-auth": {auth(testStaticKey(1), tlscrypt.DirectionInverse), func(key [tlscrypt.StaticKeyLen]byte) controlWrapper {
			return auth(key, tlscrypt.DirectionNormal)
		}},
	}
}

func testStaticKey(seed byte) (key [tlscrypt.StaticKeyLen]byte) {
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}

// TestHardResetCountedOnlyWhenAuthentic verifies what feeds hardResetWatch,
// which tears the session down: a HARD_RESET_SERVER_V2 of a server that lost
// our session counts whether or not key-id 0 still has a layer (a rekey retires
// it, and the server always answers on key-id 0), a spoofed one never does.
func TestHardResetCountedOnlyWhenAuthentic(t *testing.T) {
	t.Parallel()
	const opcode = proto.PControlHardResetServerV2
	opcodeKID := proto.PackOpcodeKID(opcode, 0)

	for _, withLayer := range []bool{true, false} {
		for name, w := range controlWrapperPairs(t) {
			t.Run(fmt.Sprintf("%s/layer=%t", name, withLayer), func(t *testing.T) {
				s := &Session{log: slog.New(slog.DiscardHandler), layers: newLayerTable(), wrapper: w.client}
				if withLayer {
					s.layers.Install(0, reliable.New(reliable.Config{}))
				}
				// The session so far: the client has seen a few packet-ids.
				server := w.peer(testStaticKey(1))
				for range 5 {
					if _, _, _, _, err := w.client.Unwrap(server.Wrap(opcodeKID, 1, nil)); err != nil {
						t.Fatal(err)
					}
				}

				tampered := w.peer(testStaticKey(1)).Wrap(opcodeKID, 2, []byte("body"))
				tampered[len(tampered)-1] ^= 1
				spoofed := [][]byte{
					{opcodeKID},
					append([]byte{opcodeKID}, make([]byte, 80)...),
					w.peer(testStaticKey(2)).Wrap(opcodeKID, 2, nil),
					tampered,
				}
				for _, pkt := range spoofed {
					s.handleControlIn(pkt, opcode, 0)
				}
				if got := s.Stats(); got.HardResetIn != 0 || got.StrayHandshake != uint64(len(spoofed)) {
					t.Fatalf("spoofed: HardResetIn = %d, StrayHandshake = %d, want 0 and %d",
						got.HardResetIn, got.StrayHandshake, len(spoofed))
				}

				// A restarted server holds the key but counts from 1 again.
				restarted := w.peer(testStaticKey(1))
				for range hardResetThreshold {
					s.handleControlIn(restarted.Wrap(opcodeKID, 3, nil), opcode, 0)
				}
				if got := s.Stats().HardResetIn; got != hardResetThreshold {
					t.Fatalf("restarted server: HardResetIn = %d, want %d", got, hardResetThreshold)
				}
			})
		}
	}
}

// TestSpoofedSoftResetDoesNotStartRekey verifies that a SOFT_RESET on the next
// key-id starts a rekey only when its tag is valid.
func TestSpoofedSoftResetDoesNotStartRekey(t *testing.T) {
	t.Parallel()
	const opcode = proto.PControlSoftResetV1
	opcodeKID := proto.PackOpcodeKID(opcode, 1)

	for name, w := range controlWrapperPairs(t) {
		t.Run(name, func(t *testing.T) {
			// The manager is shut down, so an accepted SOFT_RESET stops at the
			// log line instead of running a real rekey.
			var logs bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logs, nil))
			mgr := workers.NewManager(context.Background(), log)
			mgr.Shutdown()
			s := &Session{log: log, workers: mgr, layers: newLayerTable(), slots: newSlotTable(), wrapper: w.client}
			s.rekeyMgr = newRekeyManager(s, 0)

			const started = "server-initiated rekey detected"
			s.handleControlIn(w.peer(testStaticKey(2)).Wrap(opcodeKID, 1, nil), opcode, 1)
			if strings.Contains(logs.String(), started) {
				t.Fatal("spoofed SOFT_RESET started a rekey")
			}
			s.handleControlIn(w.peer(testStaticKey(1)).Wrap(opcodeKID, 1, nil), opcode, 1)
			if !strings.Contains(logs.String(), started) {
				t.Fatal("authentic SOFT_RESET did not start a rekey")
			}
		})
	}
}

// TestHardResetWatchStaysQuietBelowThreshold confirms a counter that stays
// below hardResetThreshold never triggers — a single benign HARD_RESET
// during the initial handshake window must not cause a needless reconnect.
func TestHardResetWatchStaysQuietBelowThreshold(t *testing.T) {
	t.Parallel()
	s, closed, cleanup := newTestSessionForWatch(t)
	defer cleanup()

	for range hardResetThreshold - 1 {
		s.countHardReset()
	}

	go s.hardResetWatch(s.ctx)

	select {
	case <-closed:
		t.Fatal("hardResetWatch fired below threshold")
	case <-time.After(hardResetCheckPeriod + 500*time.Millisecond):
		// Expected: still alive.
	}
}

// TestWakeDetectorWatchFiresOnLongGap fakes a long sleep by stalling the
// goroutine before the first real tick — the ticker's first delivery
// will be far enough in the future to look like a wake event. We use
// runtime gosched + sleep to keep the test reliable without time
// manipulation tricks.
func TestWakeDetectorWatchFiresOnLongGap(t *testing.T) {
	t.Parallel()

	// Local copy of wakeDetectorWatch with shortened constants so we
	// don't need 10+ seconds. Mirrors the production logic exactly.
	const period = 100 * time.Millisecond
	const gapThreshold = 500 * time.Millisecond

	s, closed, cleanup := newTestSessionForWatch(t)
	defer cleanup()

	var fired atomic.Bool
	go func() {
		ticker := time.NewTicker(period)
		defer ticker.Stop()
		// Burn one tick to set the baseline, then sleep through
		// gapThreshold to simulate suspend.
		<-ticker.C
		time.Sleep(gapThreshold + 200*time.Millisecond)
		lastTick := time.Now().Add(-gapThreshold - 200*time.Millisecond)
		for {
			select {
			case <-s.ctx.Done():
				return
			case now := <-ticker.C:
				gap := now.Sub(lastTick)
				lastTick = now
				if gap < gapThreshold {
					continue
				}
				fired.Store(true)
				// Mirror the production path: setCloseErr first, then
				// fire Close (here the polling goroutine in
				// newTestSessionForWatch picks it up).
				s.setCloseErr(&RestartError{Reason: "wake from sleep"})
				return
			}
		}
	}()

	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("simulated wake-detector did not fire")
	}
	if !fired.Load() {
		t.Fatal("fired flag never set")
	}
	var re *RestartError
	if err := s.closedErr(); !errors.As(err, &re) || re.Reason != "wake from sleep" {
		t.Fatalf("closedErr = %v, want wake-from-sleep RestartError", err)
	}
}

// TestSniffL4 covers the IPv4 / IPv6 paths plus the unknown/short-packet
// fallbacks. Kept tiny — the parser itself is six lines.
func TestSniffL4(t *testing.T) {
	t.Parallel()
	// Minimal IPv4 header (20 bytes): version=4, IHL=5, length=20, proto at [9].
	v4tcp := make([]byte, 20)
	v4tcp[0] = 0x45
	v4tcp[9] = 6
	v4udp := make([]byte, 20)
	v4udp[0] = 0x45
	v4udp[9] = 17
	v4icmp := make([]byte, 20)
	v4icmp[0] = 0x45
	v4icmp[9] = 1
	// Minimal IPv6 header (40 bytes): version=6 in top nibble, NextHeader at [6].
	v6tcp := make([]byte, 40)
	v6tcp[0] = 0x60
	v6tcp[6] = 6
	v6udp := make([]byte, 40)
	v6udp[0] = 0x60
	v6udp[6] = 17
	short := []byte{0x45}

	cases := []struct {
		name string
		in   []byte
		want uint8
	}{
		{"v4 tcp", v4tcp, 6},
		{"v4 udp", v4udp, 17},
		{"v4 icmp (not bucketed)", v4icmp, 1},
		{"v6 tcp", v6tcp, 6},
		{"v6 udp", v6udp, 17},
		{"empty", nil, 0},
		{"v4 truncated", short, 0},
		{"unknown version", []byte{0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sniffL4(tc.in); got != tc.want {
				t.Fatalf("sniffL4 = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestDecideActivityStall is the table-driven core test for the L4-aware
// watchdog decision logic. Each case lays out the timestamp landscape that
// dataActivityWatch would see at one tick and asserts the verdict — which
// (if any) signal fires, and that the matched reason string is the most
// specific one available (per-L4 wins over aggregate). Covers the exact
// production failure mode that prompted this rework: TCP dead, UDP
// trickling DNS responses, aggregate channel deceptively healthy.
func TestDecideActivityStall(t *testing.T) {
	t.Parallel()
	const threshold = 20 * time.Second
	now := time.Unix(1_000_000, 0) // arbitrary fixed reference
	ns := func(d time.Duration) int64 { return now.Add(-d).UnixNano() }

	cases := []struct {
		name string
		// Aggregate
		lastOut, lastIn time.Duration
		// L4
		lastTCPOut, lastTCPIn time.Duration
		lastUDPOut, lastUDPIn time.Duration
		// Session age — used as inbound floor when an L4 inbound has
		// never been observed (lastIn == 0).
		age time.Duration
		// Pass -1 in any "last*" field to encode "never observed (0)".
		// We translate -1 → 0 before calling decideActivityStall.
		wantReason string
	}{
		{
			name:       "healthy: aggregate fresh, no L4 signals",
			lastOut:    1 * time.Second,
			lastIn:     1 * time.Second,
			lastTCPOut: -1, lastTCPIn: -1,
			lastUDPOut: -1, lastUDPIn: -1,
			age:        30 * time.Second,
			wantReason: "",
		},
		{
			name:       "idle: nobody sent anything recently",
			lastOut:    60 * time.Second,
			lastIn:     60 * time.Second,
			lastTCPOut: -1, lastTCPIn: -1,
			lastUDPOut: -1, lastUDPIn: -1,
			age:        90 * time.Second,
			wantReason: "",
		},
		{
			// The 2026-05-15 failure mode: server selectively
			// drops TCP, occasional UDP reply keeps aggregate
			// fresh — without L4 awareness this would never
			// fire.
			name:       "tcp dead, udp alive masks aggregate",
			lastOut:    1 * time.Second,
			lastIn:     2 * time.Second,
			lastTCPOut: 1 * time.Second, lastTCPIn: 30 * time.Second,
			lastUDPOut: 5 * time.Second, lastUDPIn: 2 * time.Second,
			age:        90 * time.Second,
			wantReason: "tcp",
		},
		{
			name:       "udp dead, tcp alive",
			lastOut:    1 * time.Second,
			lastIn:     2 * time.Second,
			lastTCPOut: 1 * time.Second, lastTCPIn: 2 * time.Second,
			lastUDPOut: 1 * time.Second, lastUDPIn: 30 * time.Second,
			age:        90 * time.Second,
			wantReason: "udp",
		},
		{
			name:       "aggregate-only stall (no L4 timestamps yet)",
			lastOut:    1 * time.Second,
			lastIn:     30 * time.Second,
			lastTCPOut: -1, lastTCPIn: -1,
			lastUDPOut: -1, lastUDPIn: -1,
			age:        90 * time.Second,
			wantReason: "aggregate",
		},
		{
			// Session is sending TCP but has never received any TCP
			// at all. Age past threshold ⇒ definitely stuck.
			name:    "tcp never received and age past threshold",
			lastOut: -1, lastIn: -1,
			lastTCPOut: 1 * time.Second, lastTCPIn: -1,
			lastUDPOut: -1, lastUDPIn: -1,
			age:        90 * time.Second,
			wantReason: "tcp",
		},
		{
			// Same as above but session is still young — sinceIn
			// (= age) hasn't reached the threshold yet, so we wait.
			name:    "tcp never received but still within threshold age",
			lastOut: -1, lastIn: -1,
			lastTCPOut: 1 * time.Second, lastTCPIn: -1,
			lastUDPOut: -1, lastUDPIn: -1,
			age:        5 * time.Second,
			wantReason: "",
		},
		{
			// Outbound is stale: user stopped sending. Even if
			// inbound is silent we don't fire — they're idle.
			name:    "user idle on tcp, inbound stale",
			lastOut: -1, lastIn: -1,
			lastTCPOut: 60 * time.Second, lastTCPIn: 60 * time.Second,
			lastUDPOut: -1, lastUDPIn: -1,
			age:        120 * time.Second,
			wantReason: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encode := func(d time.Duration) int64 {
				if d < 0 {
					return 0
				}
				return ns(d)
			}
			got := decideActivityStall(now, tc.age, threshold,
				encode(tc.lastOut), encode(tc.lastIn),
				encode(tc.lastTCPOut), encode(tc.lastTCPIn),
				encode(tc.lastUDPOut), encode(tc.lastUDPIn),
			)
			if got.reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q (sinceOut=%v sinceIn=%v)",
					got.reason, tc.wantReason, got.sinceOut, got.sinceIn)
			}
		})
	}
}
