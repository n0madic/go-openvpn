// SPDX-License-Identifier: MPL-2.0

package session_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/n0madic/go-openvpn/internal/proto"
	"github.com/n0madic/go-openvpn/internal/session"
	"github.com/n0madic/go-openvpn/internal/tlscrypt"
	"github.com/n0madic/go-openvpn/internal/transport"
)

const probeGateway = "10.8.0.1"

// probedServer is a keepaliveServer with a kernel behind it that answers probes. It
// sends a PING every 10s, whatever else happens.
type probedServer struct {
	*keepaliveServer
	// answers decides about each probe; round counts from 1.
	answers atomic.Pointer[func(round int, toGateway bool) bool]
	// echo sends the user's packets back.
	echo atomic.Bool
	// chatter is sent to the client every 10s along with the PING.
	chatter [][]byte
	rounds  atomic.Int32
}

func (ps *probedServer) setAnswers(f func(round int, toGateway bool) bool) { ps.answers.Store(&f) }

func (ps *probedServer) handle(ctx context.Context) {
	ping := time.NewTicker(10 * time.Second)
	defer ping.Stop()
	for {
		var out []byte
		select {
		case <-ctx.Done():
			return
		case <-ping.C:
			out = proto.PingMagic[:]
			for _, pkt := range ps.chatter {
				select {
				case ps.inject <- pkt:
				case <-ctx.Done():
					return
				}
			}
		case pkt := <-ps.recvData:
			isProbe := pkt[9] == 1 && pkt[8] == 1
			if !isProbe {
				if !ps.echo.Load() {
					continue
				}
				out = pkt
				break
			}
			// Each round starts with the gateway.
			toGateway := [4]byte(pkt[16:20]) == [4]byte{10, 8, 0, 1}
			if toGateway {
				ps.rounds.Add(1)
			}
			if !(*ps.answers.Load())(int(ps.rounds.Load()), toGateway) {
				continue
			}
			out = probeAnswer(pkt, toGateway)
		}
		select {
		case ps.inject <- out:
		case <-ctx.Done():
			return
		}
	}
}

// probeAnswer is what a kernel sends back: an echo reply to a probe to its own
// address, "time exceeded" to one it would have to forward.
func probeAnswer(probe []byte, toGateway bool) []byte {
	pkt := slices.Clone(probe[:20])
	copy(pkt[12:], []byte{10, 8, 0, 1})
	copy(pkt[16:], probe[12:16])
	pkt[8] = 64
	if toGateway {
		pkt = append(pkt, probe[20:]...)
		pkt[20] = 0
	} else {
		pkt = append(pkt, 11, 0, 0, 0, 0, 0, 0, 0)
		pkt = append(pkt, probe...)
	}
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	return pkt
}

func dialProbed(ctx context.Context, t *testing.T, ps *probedServer, enable bool) *session.Session {
	t.Helper()
	var staticKey [tlscrypt.StaticKeyLen]byte
	_, _ = rand.Read(staticKey[:])
	serverWrap, err := tlscrypt.New(staticKey, tlscrypt.DirectionNormal)
	if err != nil {
		t.Fatal(err)
	}
	cert, pool := genSelfSignedCert(t)
	cTr, sTr := transport.MemoryPair()
	go func() { _ = ps.run(ctx, sTr, serverWrap, cert, 31, "AES-256-GCM", t) }()
	go ps.handle(ctx)
	sess, err := session.DialWithTransport(ctx, session.Config{
		Network:       "memory",
		RemoteAddr:    "memB",
		TLSConfig:     &tls.Config{ServerName: "localhost", RootCAs: pool, MinVersion: tls.VersionTLS13},
		TLSCryptV1:    staticKey[:],
		Ciphers:       []string{"AES-256-GCM"},
		DataPathProbe: enable,
	}, cTr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	return sess
}

// ipv4Out returns a packet to a host behind the server.
func ipv4Out(l4 uint8, dstPort uint16) []byte {
	pkt := make([]byte, 20+20+100)
	pkt[0], pkt[8], pkt[9] = 0x45, 64, l4
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	copy(pkt[12:], []byte{10, 8, 0, 6})
	copy(pkt[16:], []byte{198, 51, 100, 7})
	binary.BigEndian.PutUint16(pkt[22:], dstPort)
	pkt[20+12] = 5 << 4 // TCP header length; just payload for UDP
	return pkt
}

// broadcasts returns what a server or other clients send to everybody: an IPv6 router
// solicitation, mDNS and NetBIOS.
func broadcasts() [][]byte {
	solicitation := make([]byte, 48)
	solicitation[0], solicitation[5], solicitation[6], solicitation[7] = 6<<4, 8, 58, 255
	copy(solicitation[24:], []byte{0xff, 2, 15: 2})
	solicitation[40] = 133
	mdns, netbios := ipv4Out(17, 5353), ipv4Out(17, 137)
	copy(mdns[16:], []byte{224, 0, 0, 251})
	copy(netbios[16:], []byte{10, 8, 0, 255})
	return [][]byte{solicitation, mdns, netbios}
}

// TestProbeWatch runs whole sessions, with the default thresholds, against a server
// that answers probes or does not.
func TestProbeWatch(t *testing.T) {
	t.Parallel()
	always := func(int, bool) bool { return true }
	never := func(int, bool) bool { return false }
	quic, tcp := ipv4Out(17, 443), ipv4Out(6, 443)

	for name, tc := range map[string]struct {
		send  []byte        // what the user sends
		every time.Duration // how often; 0 = nothing
		echo  bool          // every packet gets a reply until the tunnel breaks
		// answers while the tunnel works.
		answers func(round int, toGateway bool) bool
		// From breaksAt to worksAt only PINGs come through; 0 = never.
		breaksAt, worksAt time.Duration
		// From stopAt to resumeAt the user sends nothing; 0 = never.
		stopAt, resumeAt time.Duration
		chatter          bool // multicast and broadcast keep coming through
		off              bool // Config.DataPathProbe is left at its default

		wantFrom, wantTo     time.Duration // when the session ends; 0 = it does not
		minRounds, maxRounds int           // probes sent by then, or in 10min
	}{
		// Broken tunnels.
		"one-way UDP, breaks later": {
			send: quic, every: 100 * time.Millisecond, answers: always, breaksAt: 200 * time.Second,
			wantFrom: 230 * time.Second, wantTo: 262 * time.Second, minRounds: 30, maxRounds: 45,
		},
		"two-way UDP, breaks later": {
			send: quic, every: 100 * time.Millisecond, echo: true, answers: always, breaksAt: 200 * time.Second,
			wantFrom: 260 * time.Second, wantTo: 262 * time.Second, minRounds: 30, maxRounds: 33,
		},
		// Long enough for the client not to count it as born broken, see
		// openvpn.Config.StableSessionThreshold.
		"breaks right after connecting": {
			send: quic, every: 100 * time.Millisecond, answers: always, breaksAt: 5 * time.Second,
			wantFrom: 60 * time.Second, wantTo: 62 * time.Second, minRounds: 30, maxRounds: 33,
		},
		"WireGuard keepalives only": {
			send: quic, every: 25 * time.Second, answers: always, breaksAt: 200 * time.Second,
			wantFrom: 230 * time.Second, wantTo: 290 * time.Second, minRounds: 30, maxRounds: 45,
		},
		"only multicast and broadcast come through": {
			send: quic, every: 100 * time.Millisecond, answers: always, breaksAt: 200 * time.Second, chatter: true,
			wantFrom: 230 * time.Second, wantTo: 262 * time.Second, minRounds: 30, maxRounds: 45,
		},
		"server ignores pings": {
			send: quic, every: 100 * time.Millisecond, breaksAt: 200 * time.Second,
			answers:  func(_ int, toGateway bool) bool { return !toGateway },
			wantFrom: 230 * time.Second, wantTo: 262 * time.Second, minRounds: 30, maxRounds: 45,
		},
		"server sends no time exceeded": {
			send: quic, every: 100 * time.Millisecond, breaksAt: 200 * time.Second,
			answers:  func(_ int, toGateway bool) bool { return toGateway },
			wantFrom: 230 * time.Second, wantTo: 262 * time.Second, minRounds: 30, maxRounds: 45,
		},
		"first answer comes late": {
			send: quic, every: 100 * time.Millisecond, echo: true, breaksAt: 200 * time.Second,
			answers:  func(round int, _ bool) bool { return round >= 6 },
			wantFrom: 260 * time.Second, wantTo: 262 * time.Second, minRounds: 35, maxRounds: 38,
		},
		"dead TCP is not excused by an answer": {
			send: tcp, every: 100 * time.Millisecond, answers: always,
			wantFrom: 20 * time.Second, wantTo: 26 * time.Second, minRounds: 1, maxRounds: 1,
		},

		// Nothing to conclude, or nothing wrong.
		"healthy one-way UDP": {
			send: quic, every: 100 * time.Millisecond, answers: always, minRounds: 15, maxRounds: 21,
		},
		"healthy two-way UDP": {
			send: quic, every: 100 * time.Millisecond, echo: true, answers: always, minRounds: 1, maxRounds: 1,
		},
		"most probes lost": {
			send: quic, every: 100 * time.Millisecond, minRounds: 100, maxRounds: 250,
			answers: func(round int, _ bool) bool { return round%9 == 1 },
		},
		"server never answers, one-way UDP": {
			send: quic, every: 100 * time.Millisecond, answers: never, minRounds: 3, maxRounds: 3,
		},
		"server never answers, two-way UDP": {
			send: quic, every: 100 * time.Millisecond, echo: true, answers: never, breaksAt: 200 * time.Second,
			minRounds: 8, maxRounds: 8,
		},
		"broken, but the user is idle": {
			answers: always, breaksAt: 10 * time.Second, minRounds: 1, maxRounds: 1,
		},
		"broken, but the user has stopped": {
			send: quic, every: 100 * time.Millisecond, echo: true, answers: always,
			breaksAt: 200 * time.Second, stopAt: 215 * time.Second, minRounds: 10, maxRounds: 17,
		},
		"few probes, all lost, after a pause": {
			send: quic, every: 100 * time.Millisecond, answers: always,
			breaksAt: 2 * time.Second, worksAt: 63 * time.Second,
			stopAt: time.Second, resumeAt: 59 * time.Second, minRounds: 15, maxRounds: 30,
		},
		"many probes lost before a pause": {
			send: quic, every: 100 * time.Millisecond, answers: always,
			breaksAt: 5 * time.Second, worksAt: 58 * time.Second,
			stopAt: 25 * time.Second, resumeAt: 60 * time.Second, minRounds: 35, maxRounds: 50,
		},
		"off by default": {
			send: quic, every: 100 * time.Millisecond, answers: always, breaksAt: 200 * time.Second, off: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				ps := &probedServer{keepaliveServer: newKeepaliveServer()}
				ps.pingInterval, ps.pingRestart, ps.gateway = 10, 60, probeGateway
				ps.setAnswers(tc.answers)
				ps.echo.Store(tc.echo)
				if tc.chatter {
					ps.chatter = broadcasts()
				}
				sess := dialProbed(ctx, t, ps, !tc.off)
				defer func() { _ = sess.Close() }()
				start := time.Now()

				if tc.breaksAt > 0 {
					time.AfterFunc(tc.breaksAt, func() {
						ps.setAnswers(never)
						ps.echo.Store(false)
					})
				}
				if tc.worksAt > 0 {
					time.AfterFunc(tc.worksAt, func() {
						ps.setAnswers(tc.answers)
						ps.echo.Store(tc.echo)
					})
				}
				if tc.every > 0 {
					go func() {
						for {
							age := time.Since(start)
							paused := tc.stopAt > 0 && age >= tc.stopAt && (tc.resumeAt == 0 || age < tc.resumeAt)
							if !paused {
								if _, err := sess.Write(tc.send); err != nil {
									return
								}
							}
							select {
							case <-time.After(tc.every):
							case <-ctx.Done():
								return
							}
						}
					}()
				}
				ended := make(chan error, 1)
				go func() {
					buf := make([]byte, 1500)
					for {
						n, err := sess.Read(buf)
						if err != nil {
							ended <- err
							return
						}
						if got := buf[:n]; !tc.chatter && (!tc.echo || !slices.Equal(got, tc.send)) {
							t.Errorf("the user got a packet that is not theirs: % x", got)
						}
					}
				}()

				var err error
				select {
				case err = <-ended:
				case <-time.After(10 * time.Minute):
				}
				age := time.Since(start)
				if rounds := int(ps.rounds.Load()); rounds < tc.minRounds || rounds > tc.maxRounds {
					t.Errorf("%d rounds of probes, want %d-%d", rounds, tc.minRounds, tc.maxRounds)
				}
				if tc.wantTo == 0 {
					if err != nil {
						t.Fatalf("session ended after %s: %v", age, err)
					}
					return
				}
				var re *session.RestartError
				if !errors.As(err, &re) || re.Reason != "data-activity stuck" {
					t.Fatalf("after %s: got %v, want a RestartError", age, err)
				}
				if age < tc.wantFrom || age > tc.wantTo {
					t.Errorf("session ended after %s, want %s-%s", age, tc.wantFrom, tc.wantTo)
				}
			})
		})
	}
}
