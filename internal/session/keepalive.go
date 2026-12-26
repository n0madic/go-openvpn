// SPDX-License-Identifier: MPL-2.0

package session

import (
	"context"
	"encoding/binary"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/n0madic/go-openvpn/internal/data"
	"github.com/n0madic/go-openvpn/internal/proto"
)

// Default keepalive timings used when the server's PUSH_REPLY omits
// `ping`/`ping-restart`. Several real providers (ProtonVPN among them)
// don't push these values, so honouring the push reply verbatim would
// leave the tunnel with no keepalive at all and the server would drop
// the session after its own ping-restart fires. Pushed values always
// win when present.
const (
	defaultPingInterval = 15 * time.Second
	defaultPingRestart  = 60 * time.Second

	// dataActivityCheckPeriod is how often dataActivityWatch samples
	// last-inbound/last-outbound timestamps.
	dataActivityCheckPeriod = 5 * time.Second

	// dataActivityWarmup is the grace period after session-up during
	// which dataActivityWatch never fires. Lets the tunnel settle and
	// avoids a false positive from a transient stall during the first
	// burst of post-handshake traffic.
	dataActivityWarmup = 60 * time.Second

	// dataActivityStuckThreshold is how long packets that call for a reply
	// may go without one, while the user keeps sending them, before we
	// conclude the data path is stuck and trigger a reconnect.
	// pingRestartWatch alone misses this because server-side PINGs keep
	// lastInbound fresh.
	dataActivityStuckThreshold = 60 * time.Second

	// dataActivityWarmupFast / dataActivityStuckThresholdFast /
	// dataActivityFastWindow tighten the watchdog during the first
	// FastWindow after session-up. A freshly-installed session is
	// empirically much more likely to be wedged than a steady-state
	// one: post-reconnect failure modes include server-side state
	// loss for the previous peer-id, source-port-keyed rate limits
	// surviving the reconnect, NAT mapping drift, and gVisor TCP
	// zombies retransmitting on the previous tunnel IP. Spending
	// the full 60s steady threshold confirming each of those is the
	// difference between "tunnel jitters for a few seconds" and
	// "tunnel froze for over a minute". Two minutes is generous
	// enough that any genuine handshake/app-discovery latency
	// straddling a reconnect falls inside the window; past that we
	// trust the relationship enough to revert to the more
	// false-positive-resistant steady values.
	dataActivityWarmupFast         = 10 * time.Second
	dataActivityStuckThresholdFast = 20 * time.Second
	dataActivityFastWindow         = 2 * time.Minute

	// hardResetCheckPeriod is how often hardResetWatch checks for a lost
	// session. Also the slack it allows a server PING on top of the ping
	// interval.
	hardResetCheckPeriod = 5 * time.Second

	// hardResetThreshold is the number of inbound
	// P_CONTROL_HARD_RESET_SERVER_V2 events tolerated before we force
	// AutoReconnect. The server only sends HARD_RESET when it has lost
	// state; a single retry is benign (network burble during initial
	// handshake), but 3+ with no data from the server in between mean it
	// has forgotten our session and we're now in a useless "we think we're
	// connected, server doesn't" zombie. Typical after-laptop-sleep
	// aftermath. Not sufficient on its own, see serverLostSession.
	hardResetThreshold = 3

	// wakeDetectGapThreshold is the minimum tick gap (relative to the
	// expected sampling period) that we treat as evidence the host slept.
	// macOS App Nap and ordinary scheduler delays produce gaps under a
	// few seconds; anything beyond this is almost certainly suspend.
	wakeDetectPeriod       = 1 * time.Second
	wakeDetectGapThreshold = 10 * time.Second
)

// applyKeepaliveDefaults fills in ping/ping-restart on the parsed PushReply
// when the server didn't push them. Pushed values always win.
func (s *Session) applyKeepaliveDefaults() {
	if s.pushReply.PingInterval <= 0 {
		s.pushReply.PingInterval = defaultPingInterval
	}
	if s.pushReply.PingRestart <= 0 {
		s.pushReply.PingRestart = defaultPingRestart
	}
}

// keepaliveLoop seals the OpenVPN PING magic into a P_DATA_V2 packet on the
// active slot when no outbound traffic has happened for at least
// PushReply.PingInterval. Exits on session shutdown.
//
// Per OpenVPN protocol semantics ("Ping remote ... if no packets have been
// sent for at least n seconds" — link-options.rst), a PING is only emitted
// when no real user-data outbound traffic has happened within the last
// interval — `forward.c::process_outgoing_link` resets `ping_send_interval`
// after every outbound packet, *including PINGs themselves*. We mirror
// that by checking BOTH s.lastUserOutbound (set by Session.WriteCtx;
// PINGs intentionally don't touch it so dataActivityWatch can tell user
// traffic apart from keepalive) AND a loop-local `lastPingSent` (so a
// PING also resets the schedule, otherwise the fine-grained ticker would
// keep firing PINGs back-to-back during idle).
//
// We sample at interval/4 (≥250ms) rather than once per interval — that
// way the next PING fires promptly once the silence threshold is crossed,
// instead of being delayed by up to a full interval.
//
// Transient WritePacket errors (kernel SO_SNDBUF saturation under burst
// load → ENOBUFS) are non-fatal: we log at Debug and wait for the next
// tick. Stopping the loop on the first hiccup would silently mute
// keepalives for the rest of the session.
func (s *Session) keepaliveLoop(ctx context.Context) {
	interval := s.pushReply.PingInterval
	if interval <= 0 {
		return
	}
	period := max(interval/4, 250*time.Millisecond)
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	// Seed lastPingSent to "now" — same effect as the upstream OpenVPN
	// event_timeout that starts armed at session-up. A PING is due only
	// after `interval` of silence relative to this moment.
	lastPingSent := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if s.closed.Load() {
				return
			}
			// "No outbound for at least `interval`" guard, matching
			// upstream OpenVPN where any outbound packet resets the
			// ping schedule. Take the most recent of user data and
			// our own previous PING — whichever is newer pushes the
			// next PING further out.
			lastOut := time.Unix(0, s.lastUserOutbound.Load())
			//nolint:gocritic // time.Time isn't Ordered; max() wouldn't compile.
			if lastPingSent.After(lastOut) {
				lastOut = lastPingSent
			}
			if now.Sub(lastOut) < interval {
				continue
			}
			kid, ok := s.sendOwn(ctx, "keepalive", proto.PingMagic[:])
			if !ok {
				continue
			}
			lastPingSent = now
			s.log.Debug("keepalive PING sent", "kid", kid)
		}
	}
}

// sendOwn sends a data packet of ours, a PING or a probe, on the active slot. It
// bypasses WriteCtx, so that such packets don't pass for user traffic. what goes
// into the log.
func (s *Session) sendOwn(ctx context.Context, what string, pkt []byte) (kid uint8, ok bool) {
	slot := s.slots.Active()
	if slot == nil {
		return 0, false
	}
	wire, err := slot.Seal(pkt)
	if err != nil {
		s.log.Debug(what+" seal failed", "err", err)
		return 0, false
	}
	werr := s.transport.WritePacket(ctx, wire)
	data.ReleaseSealedBuf(wire)
	if werr != nil && ctx.Err() != nil {
		return 0, false // the session is being closed
	}
	if werr != nil {
		s.statsOutboundErr.Add(1)
		s.lastOutboundErrNs.Store(time.Now().UnixNano())
		// WARN so the operator sees such failures without -v=debug. Recurring
		// ones will surface in the next stats tick too.
		s.log.Warn(what+" WritePacket failed",
			"err", werr,
			"outbound_err_total", s.statsOutboundErr.Load(),
		)
		return 0, false
	}
	s.statsOutboundOK.Add(1)
	return slot.KeyID, true
}

// statsLogPeriod is how often statsLogger emits a packet-flow summary.
const statsLogPeriod = 30 * time.Second

// statsLogger periodically logs the session's packet-flow counters so an
// operator can see at a glance whether the tunnel is healthy or whether
// inbound packets are being dropped at the ingress channel (which would
// have been the silent failure mode before non-blocking handleDataIn).
// Logs at WARN when drops are non-zero (operator needs to know), DEBUG
// otherwise. The final tick before shutdown is dispatched from Close()
// itself, not from here.
func (s *Session) statsLogger(ctx context.Context) {
	ticker := time.NewTicker(statsLogPeriod)
	defer ticker.Stop()
	var prevForwarded, prevDropped, prevPingIn, prevOpenFailed, prevStray, prevHardReset uint64
	var prevOutOK, prevOutErr, prevENOBUFS uint64

	// transportENOBUFS is an optional capability some transports expose
	// (UDP does). When the kernel send buffer fills up the transport
	// blocks the writer goroutine for a brief backoff instead of
	// returning the error straight back to gVisor TCP — exposing the
	// retry count lets operators see backpressure activity without
	// the WARN flood we used to get from amplified retransmits.
	type enobufsReporter interface {
		ENOBUFSRetries() uint64
	}
	enobufsLoader := func() uint64 { return 0 }
	if r, ok := s.transport.(enobufsReporter); ok {
		enobufsLoader = r.ENOBUFSRetries
	}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			forwarded := s.statsForwarded.Load()
			dropped := s.statsDroppedFull.Load()
			pingIn := s.statsPingIn.Load()
			openFailed := s.statsOpenFailed.Load()
			stray := s.statsStrayHandshake.Load()
			hardReset := s.statsHardResetIn.Load()
			outOK := s.statsOutboundOK.Load()
			outErr := s.statsOutboundErr.Load()
			enobufs := enobufsLoader()
			deltaForwarded := forwarded - prevForwarded
			deltaDropped := dropped - prevDropped
			deltaPingIn := pingIn - prevPingIn
			deltaOpenFailed := openFailed - prevOpenFailed
			deltaStray := stray - prevStray
			deltaHardReset := hardReset - prevHardReset
			deltaOutOK := outOK - prevOutOK
			deltaOutErr := outErr - prevOutErr
			deltaENOBUFS := enobufs - prevENOBUFS
			prevForwarded = forwarded
			prevDropped = dropped
			prevPingIn = pingIn
			prevOpenFailed = openFailed
			prevStray = stray
			prevHardReset = hardReset
			prevOutOK = outOK
			prevOutErr = outErr
			prevENOBUFS = enobufs
			// Time since last successful inbound — the strongest signal
			// that the tunnel is or isn't carrying real bytes RIGHT NOW.
			sinceLastIn := now.Sub(time.Unix(0, s.lastDataInbound.Load()))
			level := slog.LevelDebug
			// Anything unusual deserves WARN so it surfaces without -v:
			// ingress drops, decrypt failures, server-driven re-handshake
			// attempts, outbound write errors, sustained kernel buffer
			// pressure (ENOBUFS backoff happening a lot), or a stuck
			// data path (no new forwarded packets for at least one
			// interval).
			if deltaDropped > 0 || deltaOpenFailed > 0 || deltaHardReset > 0 || deltaOutErr > 0 ||
				deltaENOBUFS > 10 ||
				(deltaForwarded == 0 && sinceLastIn > statsLogPeriod) {
				level = slog.LevelWarn
			}
			s.log.Log(ctx, level, "session stats",
				"interval", statsLogPeriod,
				"delta_forwarded", deltaForwarded,
				"delta_dropped", deltaDropped,
				"delta_ping_in", deltaPingIn,
				"delta_open_failed", deltaOpenFailed,
				"delta_stray_handshake", deltaStray,
				"delta_hard_reset_in", deltaHardReset,
				"delta_outbound_ok", deltaOutOK,
				"delta_outbound_err", deltaOutErr,
				"delta_enobufs_retries", deltaENOBUFS,
				"since_last_data_in", sinceLastIn.Round(time.Millisecond),
				"forwarded_total", forwarded,
				"dropped_total", dropped,
				"ping_in_total", pingIn,
				"open_failed_total", openFailed,
				"stray_handshake_total", stray,
				"hard_reset_in_total", hardReset,
				"outbound_ok_total", outOK,
				"outbound_err_total", outErr,
				"enobufs_retries_total", enobufs,
			)
		}
	}
}

// dataActivityWatch is a watchdog that detects the "tunnel alive at
// protocol level but data path stuck" failure mode and forces a reconnect.
//
// The standard pingRestartWatch fires only on *complete* inbound silence,
// but PingMagic packets keep s.lastInbound fresh. Several real failure
// modes (gVisor link endpoint stall, server-side data-path glitch) leave
// PINGs flowing while user traffic is silently dropped — pingRestartWatch
// never fires, AutoReconnect never kicks in, and the user has to restart
// the process manually.
//
// This watch fires when packets that call for a reply have gone without any
// for the active threshold and the user is still sending them. See replyWait
// for the rule and callsForReply for what counts.
//
// Adaptive thresholds: for the first DataActivityFastWindow after
// session-up we use the tighter fast warmup / threshold pair; after
// that we relax to the steady values. A freshly-installed session is
// empirically more likely to be wedged than a steady-state one — see
// the constant block above for the failure-mode catalogue. Outside
// the fast window the longer steady threshold keeps the watchdog from
// false-firing on normal app-level slowdowns.
//
// Closing is dispatched on a fresh goroutine so this watcher (managed
// by s.workers) returns before Close calls s.workers.Wait, avoiding a
// self-wait deadlock — same pattern as pingRestartWatch.
func (s *Session) dataActivityWatch(ctx context.Context) {
	warmupSteady := s.cfg.DataActivityWarmup
	if warmupSteady <= 0 {
		warmupSteady = dataActivityWarmup
	}
	thresholdSteady := s.cfg.stuckThreshold()
	warmupFast := s.cfg.DataActivityWarmupFast
	if warmupFast <= 0 {
		warmupFast = dataActivityWarmupFast
	}
	thresholdFast := s.cfg.DataActivityStuckThresholdFast
	if thresholdFast <= 0 {
		thresholdFast = dataActivityStuckThresholdFast
	}
	fastWindow := s.cfg.DataActivityFastWindow
	if fastWindow <= 0 {
		fastWindow = dataActivityFastWindow
	}
	// Clamp fast values so they never EXCEED steady — a "fast" phase
	// that's actually slower than steady is incoherent. Hit when a
	// caller (almost always a test) sets very short steady values and
	// leaves the fast fields at zero, so the package defaults of
	// 10s/20s would otherwise paradoxically stretch the test before
	// the steady values could fire.
	if warmupFast > warmupSteady {
		warmupFast = warmupSteady
	}
	if thresholdFast > thresholdSteady {
		thresholdFast = thresholdSteady
	}
	// Sample at no faster than 100ms (avoid CPU burn on tiny test thresholds)
	// and no slower than dataActivityCheckPeriod (default sampling rate).
	// Drive the sampling rate off the FAST threshold so the fast phase
	// reacts on its own cadence, not at the slower steady cadence.
	period := thresholdFast / 4
	switch {
	case period < 100*time.Millisecond:
		period = 100 * time.Millisecond
	case period > dataActivityCheckPeriod:
		period = dataActivityCheckPeriod
	}
	start := time.Now()
	s.stallThreshold.Store(int64(thresholdFast))
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			age := now.Sub(start)
			warmup, threshold := warmupSteady, thresholdSteady
			phase := "steady"
			if age < fastWindow {
				warmup, threshold = warmupFast, thresholdFast
				phase = "fast"
			}
			s.stallThreshold.Store(int64(threshold))
			if age < warmup {
				continue
			}
			decision := s.activityStall(now, threshold)
			if decision.reason == "" {
				continue
			}
			s.log.Warn("data-activity watch: user sending but no reply; forcing reconnect",
				"signal", decision.reason,
				"unanswered_for", decision.unanswered,
				"since_outbound", decision.sinceOut,
				"threshold", threshold,
				"phase", phase,
				"age", age,
				"forwarded", s.statsForwarded.Load(),
				"dropped_full", s.statsDroppedFull.Load(),
				"ping_in", s.statsPingIn.Load(),
				"open_failed", s.statsOpenFailed.Load(),
			)
			s.setCloseErr(&RestartError{Reason: "data-activity stuck"})
			go func() { _ = s.Close() }()
			return
		}
	}
}

// L4 protocol numbers used by sniffL4. Mirrors the values from
// pkg/netstack/endpoint.dispatchInbound — kept private to session so
// the watchdog doesn't pull a cross-module dependency on netstack just
// to recognise TCP/UDP.
const (
	l4ProtoICMP   uint8 = 1
	l4ProtoTCP    uint8 = 6
	l4ProtoUDP    uint8 = 17
	l4ProtoICMPv6 uint8 = 58
)

// sniffL4 returns the IPv4/IPv6 L4 protocol number from a plaintext IP
// datagram, or 0 for "unknown / not-bucketable" (ICMP, fragments,
// IPv6 extension chains we don't walk, malformed). Used by
// noteDataInbound / noteUserOutbound to feed the per-L4 liveness timestamps.
// Same parser as pkg/netstack — keeping a single-line implementation
// here is cheaper than threading a helper across module boundaries.
func sniffL4(pkt []byte) uint8 {
	if len(pkt) < 1 {
		return 0
	}
	switch pkt[0] >> 4 {
	case 4:
		// IPv4 protocol field at byte 9; minimum IHL=5 (20 bytes).
		if len(pkt) < 20 {
			return 0
		}
		return pkt[9]
	case 6:
		// IPv6 NextHeader at byte 6. Extension headers (HBH,
		// Routing, Fragment) would chain to the real L4; we
		// don't walk them — mis-bucketing a packet with extension
		// headers as "other" is harmless for the watchdog because
		// it just means we don't update the L4-specific timestamp
		// and the aggregate path still tracks it.
		if len(pkt) < 40 {
			return 0
		}
		return pkt[6]
	}
	return 0
}

// isMulticast reports whether pkt goes to an IPv4 or IPv6 multicast address or to
// 255.255.255.255. The rest of 240.0.0.0/4 is unicast: a server may well assign
// tunnel addresses from it.
func isMulticast(pkt []byte) bool {
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4:
		return pkt[16]>>4 == 0xe || binary.BigEndian.Uint32(pkt[16:]) == 0xffffffff
	case len(pkt) >= 40 && pkt[0]>>4 == 6:
		return pkt[24] == 0xff
	}
	return false
}

// callsForReply reports whether the other end has to answer pkt, so that silence
// means something. When in doubt it does, except for UDP: most of it may well be
// one-way (syslog, metrics, media), so only DNS queries count there.
func callsForReply(pkt []byte) bool {
	l4 := sniffL4(pkt)
	if len(pkt) < 20 || pkt[0]>>4 != 4 && pkt[0]>>4 != 6 {
		return true // not IP
	}
	if isMulticast(pkt) {
		return false // IGMP, mDNS, neighbour discovery, ...
	}
	// payload stays nil for a later IPv4 fragment: it has no L4 header.
	var payload []byte
	if pkt[0]>>4 == 4 {
		hdrLen := int(pkt[0]&0x0f) * 4
		if fragOffset := binary.BigEndian.Uint16(pkt[6:]) & 0x1fff; fragOffset == 0 && len(pkt) > hdrLen {
			payload = pkt[hdrLen:]
		}
	} else if len(pkt) >= 40 {
		payload = pkt[40:]
	}
	switch l4 {
	case l4ProtoTCP:
		if len(payload) < 20 {
			return true
		}
		const fin, syn, rst = 0x01, 0x02, 0x04
		flags, hdrLen := payload[13], int(payload[12]>>4)*4
		// A bare ACK, usually the last packet of a conversation, gets no answer.
		// A TCP keepalive probe does, but looks the same.
		return flags&rst == 0 && (flags&(fin|syn) != 0 || len(payload) > hdrLen)
	case l4ProtoUDP:
		const dnsPort = 53
		return len(payload) >= 4 && binary.BigEndian.Uint16(payload[2:]) == dnsPort
	case l4ProtoICMP:
		const echoRequest = 8
		return len(payload) > 0 && payload[0] == echoRequest
	case l4ProtoICMPv6:
		const echoRequest = 128
		return len(payload) > 0 && payload[0] == echoRequest
	}
	return true
}

// replyWait tracks how long outbound packets that call for a reply have gone
// without one. The wait starts with the first such packet after the last inbound
// one, so neither a quiet period nor packets nobody has to answer add to it.
// lastIn is the time of that inbound packet; all times are UnixNano.
type replyWait struct {
	first atomic.Int64 // start of the wait; valid while last > lastIn
	last  atomic.Int64 // latest packet that calls for a reply
}

// sent records such a packet. A pause of at least maxPause starts a new wait:
// what was sent before it has been given up on.
func (w *replyWait) sent(at, lastIn int64, maxPause time.Duration) {
	if last := w.last.Load(); last <= lastIn || at-last >= int64(maxPause) {
		w.first.Store(at)
	}
	// After first: overdue reads them the other way round, so it never pairs
	// the start of an old wait with a new packet.
	w.last.Store(at)
}

// pending returns how long the wait has lasted and how long ago the last packet
// was sent. ok is false if there is nothing to wait for, or if the user has stopped
// sending for maxPause.
func (w *replyWait) pending(now, lastIn int64, maxPause time.Duration) (unanswered, sinceOut time.Duration, ok bool) {
	last := w.last.Load()
	unanswered, sinceOut = time.Duration(now-w.first.Load()), time.Duration(now-last)
	return unanswered, sinceOut, last > lastIn && sinceOut < maxPause
}

// overdue reports whether the wait has reached threshold while the user is still
// trying, i.e. sent the last packet less than half the threshold ago. That
// leaves room for TCP retransmits, whose intervals double.
func (w *replyWait) overdue(now, lastIn int64, threshold time.Duration) (unanswered, sinceOut time.Duration, ok bool) {
	unanswered, sinceOut, ok = w.pending(now, lastIn, threshold/2)
	return unanswered, sinceOut, ok && unanswered >= threshold
}

// noteUserOutbound feeds the liveness timestamps with a packet the user sent at
// the given time. Keepalive PINGs bypass it.
func (s *Session) noteUserOutbound(pkt []byte, at time.Time) {
	nowNs := at.UnixNano()
	s.lastUserOutbound.Store(nowNs)
	if s.probe != nil {
		s.probe.noteSent(nowNs)
	}
	if !callsForReply(pkt) {
		return
	}
	maxPause := time.Duration(s.stallThreshold.Load())
	s.waitAny.sent(nowNs, s.lastDataInbound.Load(), maxPause)
	switch sniffL4(pkt) {
	case l4ProtoTCP:
		s.waitTCP.sent(nowNs, s.lastDataInboundTCP.Load(), maxPause)
	case l4ProtoUDP:
		s.waitUDP.sent(nowNs, s.lastDataInboundUDP.Load(), maxPause)
	}
}

// noteDataInbound feeds the liveness timestamps with a decrypted non-PING
// packet. The per-L4 ones catch what the aggregate misses: a steady trickle of
// UDP (DNS replies, QUIC keepalives) keeps it fresh while TCP is completely
// dead. Packets of unknown L4 feed the aggregate only.
func (s *Session) noteDataInbound(pkt []byte, at time.Time) {
	nowNs := at.UnixNano()
	s.lastDataInbound.Store(nowNs)
	if s.probe != nil {
		s.probe.noteData(pkt, nowNs)
	}
	switch sniffL4(pkt) {
	case l4ProtoTCP:
		s.lastDataInboundTCP.Store(nowNs)
	case l4ProtoUDP:
		s.lastDataInboundUDP.Store(nowNs)
	}
}

// activityStallDecision is the verdict from activityStall. A non-empty reason
// means the watchdog should fire; the durations are for the log line.
type activityStallDecision struct {
	reason     string // "" = healthy; "tcp" / "udp" / "aggregate" = fire
	unanswered time.Duration
	sinceOut   time.Duration
}

// activityStall is the decision core of dataActivityWatch. The per-L4 signals go
// before the aggregate so the log records the most specific cause: "TCP is dead
// while DNS still works" (tcp) rather than "the tunnel is dead" (aggregate).
func (s *Session) activityStall(now time.Time, threshold time.Duration) activityStallDecision {
	for _, sig := range []struct {
		reason string
		wait   *replyWait
		lastIn *atomic.Int64
	}{
		{"tcp", &s.waitTCP, &s.lastDataInboundTCP},
		{"udp", &s.waitUDP, &s.lastDataInboundUDP},
		{"aggregate", &s.waitAny, &s.lastDataInbound},
	} {
		if unanswered, sinceOut, ok := sig.wait.overdue(now.UnixNano(), sig.lastIn.Load(), threshold); ok {
			return activityStallDecision{reason: sig.reason, unanswered: unanswered, sinceOut: sinceOut}
		}
	}
	return activityStallDecision{}
}

// pingRestartWatch closes the session with a *RestartError when no inbound
// data packet (real traffic or PING) has been observed for at least
// PushReply.PingRestart. Mirrors OpenVPN's ping-restart semantic.
//
// Closing is dispatched on a fresh goroutine so this watcher (which itself
// is managed by s.workers) returns before Close calls s.workers.Wait,
// avoiding a self-wait deadlock.
func (s *Session) pingRestartWatch(ctx context.Context) {
	restart := s.pushReply.PingRestart
	if restart <= 0 {
		return
	}
	// Poll at no slower than every second so a small restart value (used in
	// tests, and in some real configs) reacts promptly, but no faster than
	// 100ms so we don't burn CPU on long-living idle sessions.
	period := restart / 4
	switch {
	case period < 100*time.Millisecond:
		period = 100 * time.Millisecond
	case period > time.Second:
		period = time.Second
	}
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			last := time.Unix(0, s.lastInbound.Load())
			idle := now.Sub(last)
			if idle < restart {
				continue
			}
			s.log.Warn("ping-restart fired, requesting reconnect",
				"idle", idle, "threshold", restart)
			s.setCloseErr(&RestartError{Reason: "ping-restart timeout"})
			// Detach Close from this goroutine so s.workers.Wait inside
			// Close doesn't deadlock waiting on us.
			go func() { _ = s.Close() }()
			return
		}
	}
}

// countHardReset records an authentic P_CONTROL_HARD_RESET_SERVER_V2. Called
// from readLoop only, like handleDataIn, so lastInbound cannot move under it.
func (s *Session) countHardReset() {
	s.statsHardResetIn.Add(1)
	if last := s.lastInbound.Load(); s.hardResetInbound.Load() != last {
		// In this order: serverLostSession must never see the old run paired
		// with the new lastInbound.
		s.hardResetRun.Store(0)
		s.hardResetInbound.Store(last)
	}
	s.hardResetRun.Add(1)
}

// serverLostSession reports whether hard resets prove that the server has
// forgotten us (typical aftermath of a laptop suspend that outran the server's
// ping-restart). It takes both:
//
//   - hardResetThreshold of them since the last data packet we could decrypt;
//     a single retry during a network burble is not enough;
//   - no such packet for longer than a live server may stay silent, i.e. its
//     PING is overdue.
//
// Hard resets alone prove nothing, even with a valid tag: a tls-auth or
// tls-crypt v1 key is usually shared by all clients of a server, so any of them
// can sign one, and a recorded one can be replayed. Data packets are sealed
// with the keys of this session, which nobody else has.
//
// A server that sends no PINGs at all looks dead while the tunnel is idle, so
// such a session can still be reset by forged packets.
func (s *Session) serverLostSession(now time.Time) bool {
	last := s.lastInbound.Load()
	if s.hardResetInbound.Load() != last || s.hardResetRun.Load() < hardResetThreshold {
		return false
	}
	return now.Sub(time.Unix(0, last)) > s.pushReply.PingInterval+hardResetCheckPeriod
}

// hardResetWatch closes the session with a *RestartError when the server
// keeps sending P_CONTROL_HARD_RESET_SERVER_V2 packets — that's the server
// telling us "I lost your session, please re-handshake". `handleControlIn`
// counts these but otherwise drops them; without this watch the client would
// stay in a useless "we think we're connected, server doesn't" zombie state
// until ping-restart. See serverLostSession for the evidence it needs.
func (s *Session) hardResetWatch(ctx context.Context) {
	ticker := time.NewTicker(hardResetCheckPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			if !s.serverLostSession(now) {
				continue
			}
			s.log.Warn("hard-reset watch fired, server lost our session; forcing reconnect",
				"hard_reset_in_total", s.statsHardResetIn.Load(),
				"hard_reset_since_inbound", s.hardResetRun.Load(),
				"threshold", hardResetThreshold,
				"idle", now.Sub(time.Unix(0, s.lastInbound.Load())),
			)
			s.setCloseErr(&RestartError{Reason: "server hard-reset"})
			go func() { _ = s.Close() }()
			return
		}
	}
}

// wakeDetectorWatch detects a wall-clock jump — the textbook symptom of a
// laptop suspending and waking some seconds/minutes later — and forces a
// reconnect. After a suspend the server has almost certainly dropped our
// session (its ping-restart elapsed while our socket was frozen), and
// continuing on the old keys produces the "tunnel looks alive, nothing
// works" state. Detecting suspend lets AutoReconnect re-handshake
// immediately instead of waiting on pingRestartWatch or dataActivityWatch
// to fail.
//
// Implementation: tick every wakeDetectPeriod and check `now.Sub(lastTick)`.
// A normal tick lands within tens of milliseconds; anything larger than
// wakeDetectGapThreshold (10s) means the runtime was paused, which on a
// healthy host only happens during suspend.
//
// MUST use wall-clock-only readings (via .Round(0) to strip the monotonic
// component) — on macOS the Go runtime's monotonic clock is backed by
// mach_absolute_time, which does NOT advance during suspend. A
// time.Time.Sub of two monotonic readings across a suspend boundary
// returns ~0, defeating the gap check entirely. Stripping the monotonic
// component forces the comparison to use the wall clock instead, which
// does advance across suspend on every supported platform.
func (s *Session) wakeDetectorWatch(ctx context.Context) {
	lastTick := time.Now().Round(0)
	ticker := time.NewTicker(wakeDetectPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now().Round(0)
			gap := now.Sub(lastTick)
			lastTick = now
			if gap < wakeDetectGapThreshold {
				continue
			}
			s.log.Warn("wake detected — host appears to have slept; forcing reconnect",
				"gap", gap, "threshold", wakeDetectGapThreshold)
			s.setCloseErr(&RestartError{Reason: "wake from sleep"})
			go func() { _ = s.Close() }()
			return
		}
	}
}
