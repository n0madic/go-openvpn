// SPDX-License-Identifier: MPL-2.0

package session

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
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

// ipv4Packet builds a minimal IPv4 packet to dst with the given L4 bytes.
func ipv4Packet(proto uint8, dst [4]byte, l4 ...byte) []byte {
	p := make([]byte, 20, 20+len(l4))
	p[0], p[9] = 0x45, proto
	copy(p[16:], dst[:])
	return append(p, l4...)
}

// ipv6Packet is the IPv6 counterpart; only the first byte of dst matters here.
func ipv6Packet(next, dst0 uint8, l4 ...byte) []byte {
	p := make([]byte, 40, 40+len(l4))
	p[0], p[6], p[24] = 0x60, next, dst0
	return append(p, l4...)
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

func tcpSegment(flags uint8, payload string) []byte {
	h := make([]byte, 20)
	h[12], h[13] = 5<<4, flags
	return append(h, payload...)
}

func udpDatagram(dstPort uint16) []byte {
	return []byte{0x9c, 0x40, uint8(dstPort >> 8), uint8(dstPort), 0, 12, 0, 0, 'd', 'a', 't', 'a'}
}

var (
	testDst   = [4]byte{192, 0, 2, 1}
	pktSYN    = ipv4Packet(6, testDst, tcpSegment(tcpSYN, "")...)
	pktData   = ipv4Packet(6, testDst, tcpSegment(tcpACK, "GET /")...)
	pktACK    = ipv4Packet(6, testDst, tcpSegment(tcpACK, "")...)
	pktDNS    = ipv4Packet(17, testDst, udpDatagram(53)...)
	pktSyslog = ipv4Packet(17, testDst, udpDatagram(514)...)
	pktPing   = ipv4Packet(1, testDst, 8, 0, 0, 0)
	pktOther  = []byte("not an IP packet")
)

func TestCallsForReply(t *testing.T) {
	t.Parallel()
	fragment := slices.Clone(pktSyslog)
	fragment[7] = 1 // offset 8: what follows is not a UDP header
	options := append([]byte{0x46, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1, 1, 1, 1, 1}, tcpSegment(tcpACK, "")...)
	for name, tc := range map[string]struct {
		pkt  []byte
		want bool
	}{
		"TCP SYN":                 {pktSYN, true},
		"TCP data":                {pktData, true},
		"TCP FIN":                 {ipv4Packet(6, testDst, tcpSegment(tcpFIN|tcpACK, "")...), true},
		"TCP bare ACK":            {pktACK, false},
		"TCP bare ACK, IP option": {options, false},
		"TCP RST":                 {ipv4Packet(6, testDst, tcpSegment(tcpRST|tcpACK, "")...), false},
		"TCP truncated":           {pktSYN[:30], true},
		"DNS query":               {pktDNS, true},
		"other UDP":               {pktSyslog, false},
		"UDP fragment":            {fragment, false},
		"UDP truncated":           {pktDNS[:22], false},
		"ICMP echo":               {pktPing, true},
		"ICMP unreachable":        {ipv4Packet(1, testDst, 3, 3, 0, 0), false},
		"multicast":               {ipv4Packet(2, [4]byte{224, 0, 0, 22}, 0x22, 0, 0, 0), false},
		"multicast, last block":   {ipv4Packet(6, [4]byte{239, 255, 255, 250}, tcpSegment(tcpSYN, "")...), false},
		"broadcast DNS":           {ipv4Packet(17, [4]byte{255, 255, 255, 255}, udpDatagram(53)...), false},
		"TCP SYN to 240.0.0.0/4":  {ipv4Packet(6, [4]byte{240, 0, 0, 1}, tcpSegment(tcpSYN, "")...), true},
		"other protocol":          {ipv4Packet(47, testDst, 0, 0, 0, 0), true},
		"IPv6 SYN":                {ipv6Packet(6, 0x20, tcpSegment(tcpSYN, "")...), true},
		"IPv6 bare ACK":           {ipv6Packet(6, 0x20, tcpSegment(tcpACK, "")...), false},
		"IPv6 DNS query":          {ipv6Packet(17, 0x20, udpDatagram(53)...), true},
		"IPv6 echo":               {ipv6Packet(58, 0x20, 128, 0, 0, 0), true},
		"IPv6 neighbour advert":   {ipv6Packet(58, 0xfe, 136, 0, 0, 0), false},
		"IPv6 router solicit":     {ipv6Packet(58, 0xff, 133, 0, 0, 0), false},
		"not IP":                  {pktOther, true},
		"IPv4 truncated":          {pktSYN[:10], true},
		"IPv6 truncated":          {ipv6Packet(6, 0x20)[:30], true},
		"empty":                   {nil, true},
	} {
		if got := callsForReply(tc.pkt); got != tc.want {
			t.Errorf("%s: callsForReply = %t, want %t", name, got, tc.want)
		}
	}
}

// TestActivityStall is the core test of the watchdog's rule. Each case is a
// packet trace of a session; wantAt is the second it fires in when checked every
// second, wantReason the signal. The real watch checks every 5s, so each trace is
// also replayed with that step from every offset: it may fire up to maxDelay later.
func TestActivityStall(t *testing.T) {
	t.Parallel()
	type packet struct {
		at  float64 // seconds since session-up
		in  bool
		pkt []byte
	}
	out := func(pkt []byte, at ...float64) (ps []packet) {
		for _, a := range at {
			ps = append(ps, packet{at: a, pkt: pkt})
		}
		return ps
	}
	in := func(pkt []byte, at ...float64) []packet {
		ps := out(pkt, at...)
		for i := range ps {
			ps[i].in = true
		}
		return ps
	}
	every := func(from, to, step float64) (at []float64) {
		for a := from; a < to; a += step {
			at = append(at, a)
		}
		return at
	}
	// One request per second, each answered and the answer ACKed.
	browsing := func(from, to float64) []packet {
		return slices.Concat(
			out(pktData, every(from+0.1, to, 1)...),
			in(pktData, every(from+0.2, to, 1)...),
			out(pktACK, every(from+0.3, to, 1)...),
		)
	}
	// Retransmits back off: 1s, 2s, 4s, ...
	backoff := func(from float64) []float64 {
		return []float64{from, from + 1, from + 3, from + 7, from + 15, from + 31, from + 63}
	}

	cases := []struct {
		name       string
		trace      [][]packet
		threshold  int // seconds; default 20
		wantReason string
		wantAt     int
		maxDelay   int // seconds; default 4
	}{
		// Healthy.
		{name: "traffic both ways", trace: [][]packet{browsing(0, 100)}},
		{name: "idle", trace: [][]packet{browsing(0, 5)}},
		{name: "one packet without a reply after a quiet period", trace: [][]packet{out(pktPing, 60.9)}},
		{name: "reply still in flight after a quiet period", trace: [][]packet{out(pktSYN, 60.9), in(pktSYN, 61.1)}},
		{name: "our last ACK, then a new request just before the threshold", trace: [][]packet{browsing(0, 5), out(pktSYN, 23.9), in(pktSYN, 25.2)}},
		{name: "one-way UDP next to live TCP", trace: [][]packet{browsing(0, 100), out(pktSyslog, every(0.5, 100, 1)...)}},
		{name: "one-way UDP alone", trace: [][]packet{out(pktSyslog, every(0.5, 100, 1)...)}},
		{name: "resolver gives up on a dead DNS server", trace: [][]packet{out(pktDNS, 60, 63, 66)}},
		{name: "unanswered packets far apart", trace: [][]packet{out(pktPing, 10, 35, 60, 85)}},
		{name: "one dead host among live ones", trace: [][]packet{browsing(0, 100), out(pktSYN, backoff(5)...)}},
		{name: "TCP never answered, but not for long enough", trace: [][]packet{out(pktSYN, 0.5, 5, 10, 15), in(pktSYN, 20)}},

		// Wedged.
		{
			// The 2026-05-15 failure mode: the server drops TCP, occasional DNS
			// replies keep the aggregate fresh.
			name:       "tcp dead, udp alive masks aggregate",
			trace:      [][]packet{browsing(0, 5), out(pktData, every(5.5, 100, 0.5)...), out(pktDNS, 8, 18, 24), in(pktDNS, 8.1, 18.1, 24.1)},
			wantReason: "tcp", wantAt: 26,
		},
		{
			name:       "dns dead, tcp alive",
			trace:      [][]packet{browsing(0, 100), out(pktDNS, every(5.5, 100, 3)...)},
			wantReason: "udp", wantAt: 26,
		},
		{
			name:       "aggregate-only stall (unknown packets)",
			trace:      [][]packet{in(pktOther, 5), out(pktOther, every(5.5, 100, 1)...)},
			wantReason: "aggregate", wantAt: 26,
		},
		{
			name:       "tcp never received",
			trace:      [][]packet{out(pktSYN, every(0.5, 100, 1)...)},
			wantReason: "tcp", wantAt: 21,
		},
		{
			name:       "single connection retransmitting with backoff",
			trace:      [][]packet{browsing(0, 5), out(pktSYN, backoff(5.5)...)},
			wantReason: "tcp", wantAt: 26,
		},
		{
			// A check can fall between two retransmits, now over half the
			// threshold apart, and has to wait for the next one.
			name:       "single connection retransmitting with backoff, steady threshold",
			trace:      [][]packet{browsing(0, 5), out(pktSYN, backoff(5.5)...)},
			threshold:  60,
			wantReason: "tcp", wantAt: 66, maxDelay: 8,
		},
		{
			// Counted from the first packet nobody answered, not from the end of
			// the last conversation.
			name:       "died while idle",
			trace:      [][]packet{browsing(0, 5), out(pktData, every(60.5, 100, 1)...)},
			wantReason: "tcp", wantAt: 81,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			threshold := time.Duration(cmp.Or(tc.threshold, 20)) * time.Second
			trace := slices.Concat(tc.trace...)
			slices.SortStableFunc(trace, func(a, b packet) int { return cmp.Compare(a.at, b.at) })

			// replay checks at offset, offset+step, ... and returns the second
			// the watchdog fires in, 0 if it does not.
			replay := func(offset, step int) (sec int, reason string) {
				start := time.Unix(1_000_000, 0)
				s := &Session{}
				s.lastDataInbound.Store(start.UnixNano()) // as after Dial
				s.stallThreshold.Store(int64(threshold))
				next := 0
				for sec := offset; sec <= 100; sec += step {
					for ; next < len(trace) && trace[next].at <= float64(sec); next++ {
						p := trace[next]
						at := start.Add(time.Duration(p.at * float64(time.Second)))
						if p.in {
							s.noteDataInbound(p.pkt, at)
						} else {
							s.noteUserOutbound(p.pkt, at)
						}
					}
					if got := s.activityStall(start.Add(time.Duration(sec)*time.Second), threshold); got.reason != "" {
						return sec, got.reason
					}
				}
				return 0, ""
			}

			if sec, reason := replay(1, 1); sec != tc.wantAt || reason != tc.wantReason {
				t.Fatalf("fired at %ds with %q, want %ds with %q", sec, reason, tc.wantAt, tc.wantReason)
			}
			if tc.wantReason == "" {
				return // checking less often cannot make it fire
			}
			step := int(dataActivityCheckPeriod / time.Second)
			latest := tc.wantAt + cmp.Or(tc.maxDelay, step-1)
			for offset := 1; offset <= step; offset++ {
				if sec, reason := replay(offset, step); sec < tc.wantAt || sec > latest || reason != tc.wantReason {
					t.Errorf("checking every %ds from %ds: fired at %ds with %q, want %d-%ds with %q",
						step, offset, sec, reason, tc.wantAt, latest, tc.wantReason)
				}
			}
		})
	}
}
