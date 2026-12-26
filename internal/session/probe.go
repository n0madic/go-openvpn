// SPDX-License-Identifier: MPL-2.0

package session

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/n0madic/go-openvpn/internal/proto"
)

const (
	// probeInterval is the pause between two rounds of probes.
	probeInterval = time.Second

	// probeStartRounds is how many rounds are sent right after session-up to
	// learn whether the server answers probes at all, probeDataRounds how many
	// more if it did not. Each of the latter follows inbound data, which shows
	// that the path works, and comes at least probeRetryPause after the round
	// before it.
	probeStartRounds = 3
	probeDataRounds  = 5
	probeRetryPause  = 10 * time.Second

	// probeMinUnanswered is how many rounds in a row must go unanswered before
	// probeWatch gives up on the session. Far more than a rekey or a burst of
	// loss can cost.
	probeMinUnanswered = 10
)

// probeFarAddr is an address behind any server. It is reserved for documentation
// (RFC 5737), and with a TTL of 1 the packet does not get past the server anyway.
var probeFarAddr = netip.AddrFrom4([4]byte{192, 0, 2, 1})

// pathProbe holds the packets probeWatch sends to check the data path between us
// and the server, and what it has learned from the answers.
//
// Both kinds of probe are ICMP echo requests with a TTL of 1. The server's kernel
// answers the one to the gateway address itself, and the one to an address behind
// it with "time exceeded". Either answer will do: servers that ignore pings
// usually still send the latter.
type pathProbe struct {
	requests [][]byte
	// id is the ICMP identifier and sequence number of every probe. Random, so
	// that the user's own pings are not taken for probes.
	id uint32
	// broadcast is the broadcast address of the tunnel's subnet, if it has one.
	broadcast [4]byte
	// answered is when the last answer arrived, 0 if there has been none in this
	// session (UnixNano).
	answered atomic.Int64
	// heard is when the last answer or the last data for us in particular arrived.
	// Multicast and broadcast don't count: the server's kernel and other clients
	// send them to everybody, so they come through whether or not anybody can hear
	// us.
	heard atomic.Int64
	// wait covers every packet the user sends, whether or not it calls for a
	// reply. heard ends it.
	wait replyWait
	// threshold is how long the user may be sending without receiving anything.
	threshold time.Duration
}

// newPathProbe returns nil if the tunnel has no IPv4 address to probe from.
func newPathProbe(pr proto.PushReply, threshold time.Duration) *pathProbe {
	if !pr.LocalIP.Is4() {
		return nil
	}
	p := &pathProbe{id: rand.Uint32(), threshold: threshold}
	for _, dst := range []netip.Addr{pr.Gateway, probeFarAddr} {
		if dst.Is4() {
			p.requests = append(p.requests, echoRequest(pr.LocalIP, dst, p.id))
		}
	}
	if pr.Topology == "subnet" && pr.Netmask.Is4() {
		local := pr.LocalIP.As4()
		p.broadcast = local
		for i, m := range pr.Netmask.As4() {
			p.broadcast[i] |= ^m
		}
		if p.broadcast == local {
			p.broadcast = [4]byte{} // a /32 has none
		}
	}
	return p
}

// echoRequest builds an IPv4 ICMP echo request with a TTL of 1.
func echoRequest(src, dst netip.Addr, id uint32) []byte {
	const ipLen, icmpLen = 20, 8
	pkt := make([]byte, ipLen+icmpLen)
	srcIP, dstIP := src.As4(), dst.As4()
	pkt[0] = 4<<4 | ipLen/4
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[6] = 0x40 // don't fragment
	pkt[8] = 1    // TTL
	pkt[9] = l4ProtoICMP
	copy(pkt[12:], srcIP[:])
	copy(pkt[16:], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:], inetChecksum(pkt[:ipLen]))
	icmp := pkt[ipLen:]
	icmp[0] = icmpEchoRequest
	binary.BigEndian.PutUint32(icmp[4:], id)
	binary.BigEndian.PutUint16(icmp[2:], inetChecksum(icmp))
	return pkt
}

// inetChecksum is the checksum of RFC 1071. len(b) must be even.
func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

const (
	icmpEchoReply       = 0
	icmpDestUnreachable = 3
	icmpEchoRequest     = 8
	icmpTimeExceeded    = 11
)

// icmpv4Message returns the ICMP message in an IPv4 packet, at least its 8-byte
// header.
func icmpv4Message(pkt []byte) ([]byte, bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != l4ProtoICMP {
		return nil, false
	}
	hdrLen := int(pkt[0]&0x0f) * 4
	if hdrLen < 20 || len(pkt) < hdrLen+8 {
		return nil, false
	}
	return pkt[hdrLen:], true
}

// isAnswer reports whether an inbound packet was caused by a probe: an echo reply,
// an ICMP error that quotes the probe, or the probe itself, sent back to us.
func (p *pathProbe) isAnswer(pkt []byte) bool {
	icmp, ok := icmpv4Message(pkt)
	if !ok {
		return false
	}
	switch icmp[0] {
	case icmpDestUnreachable, icmpTimeExceeded:
		if icmp, ok = icmpv4Message(icmp[8:]); !ok || icmp[0] != icmpEchoRequest {
			return false
		}
	case icmpEchoReply, icmpEchoRequest:
	default:
		return false
	}
	return binary.BigEndian.Uint32(icmp[4:]) == p.id
}

// probeWatch closes the session with a *RestartError when the data path to the
// server is dead but neither the server's PINGs nor the traffic give it away.
//
// dataActivityWatch only counts packets somebody has to answer. A tunnel with
// nothing but QUIC, VoIP or WireGuard has none of those: silence may mean a dead
// tunnel or a peer with nothing to say. So once the user has been sending for half
// the threshold without receiving anything, probeWatch asks the server every
// second. An answer restarts the wait. If there is still none at the threshold,
// the session is replaced.
//
// It only does so if the server has answered a probe before in the same session.
// Many networks filter ICMP, and there silence means nothing. The price is that a
// session broken from the start is not noticed here, nor is a path that breaks
// behind the server, because the server itself still answers.
//
// An answered probe never overrules dataActivityWatch: the server may well be
// reachable while it drops TCP.
//
// The steady threshold applies even to a fresh session: a server that has
// answered is not the born-broken case the fast one is for. It also means that
// such a restart does not count towards openvpn.Config.MaxConsecutiveStalls (with
// the default StableSessionThreshold), so filtered ICMP can't end the client.
func (s *Session) probeWatch(ctx context.Context) {
	p := s.probe
	ticker := time.NewTicker(probeInterval)
	defer ticker.Stop()

	var (
		learnRounds int       // rounds sent while no answer had been seen
		lastLearn   time.Time // when the last of them was sent
		unanswered  int       // rounds in a row without an answer since then
		logged      bool      // that the server answers
	)
	for {
		now := time.Now()
		if !logged && p.answered.Load() != 0 {
			logged = true
			s.log.Debug("path probe: the server answers; from now on silence counts")
		}
		if p.answered.Load() == 0 {
			afterData := now.Sub(lastLearn) >= probeRetryPause && p.heard.Load() > lastLearn.UnixNano()
			if learnRounds < probeStartRounds || learnRounds < probeStartRounds+probeDataRounds && afterData {
				if s.sendProbes(ctx) {
					learnRounds++
					lastLearn = now
				}
			}
		} else if silence, waiting := p.silence(now); !waiting || silence < p.threshold/2 {
			unanswered = 0
		} else if silence >= p.threshold && unanswered >= probeMinUnanswered {
			s.log.Warn("path probe: user sending, nothing received and the server stopped answering probes; forcing reconnect",
				"silent_for", silence,
				"probes_unanswered", unanswered,
				"threshold", p.threshold,
				"last_answer", now.Sub(time.Unix(0, p.answered.Load())),
				"ping_in", s.statsPingIn.Load(),
			)
			s.setCloseErr(&RestartError{Reason: "data-activity stuck"})
			go func() { _ = s.Close() }()
			return
		} else if s.sendProbes(ctx) {
			unanswered++
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// silence returns how long the user has been sending without receiving anything,
// not even an answer to a probe. waiting is false if they have not been, or have
// stopped for half the threshold.
func (p *pathProbe) silence(now time.Time) (silence time.Duration, waiting bool) {
	silence, _, waiting = p.wait.pending(now.UnixNano(), p.heard.Load(), p.threshold/2)
	return silence, waiting
}

// noteSent records a packet the user sent.
func (p *pathProbe) noteSent(at int64) {
	p.wait.sent(at, p.heard.Load(), p.threshold)
}

// noteAnswer records an answered probe.
func (p *pathProbe) noteAnswer(at int64) {
	p.answered.Store(at)
	p.heard.Store(at)
}

// noteData records inbound data other than answers.
func (p *pathProbe) noteData(pkt []byte, at int64) {
	if isMulticast(pkt) || len(pkt) >= 20 && pkt[0]>>4 == 4 && [4]byte(pkt[16:20]) == p.broadcast {
		return
	}
	p.heard.Store(at)
}

// sendProbes sends one round of probes. A round that could not be sent proves
// nothing, so the caller must not count it.
func (s *Session) sendProbes(ctx context.Context) bool {
	for _, req := range s.probe.requests {
		if _, ok := s.sendOwn(ctx, "path probe", req); !ok {
			return false
		}
	}
	return true
}
