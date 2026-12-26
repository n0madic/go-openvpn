// SPDX-License-Identifier: MPL-2.0

package session

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"github.com/n0madic/go-openvpn/internal/proto"
)

// icmpFrom wraps an ICMP message into an IPv4 packet, with IP options if asked.
func icmpFrom(src netip.Addr, options int, icmp ...byte) []byte {
	pkt := make([]byte, 20+options, 20+options+len(icmp))
	pkt[0] = 4<<4 | byte(20+options)/4
	pkt[8], pkt[9] = 64, l4ProtoICMP
	copy(pkt[12:], src.AsSlice())
	return append(pkt, icmp...)
}

func TestNewPathProbe(t *testing.T) {
	t.Parallel()
	local, gateway := netip.MustParseAddr("10.8.0.6"), netip.MustParseAddr("10.8.0.1")
	for name, tc := range map[string]struct {
		pr   proto.PushReply
		want []netip.Addr // nil = no probe
	}{
		"gateway pushed":    {proto.PushReply{LocalIP: local, Gateway: gateway}, []netip.Addr{gateway, probeFarAddr}},
		"no gateway pushed": {proto.PushReply{LocalIP: local}, []netip.Addr{probeFarAddr}},
		"IPv6 only":         {proto.PushReply{LocalIP6: netip.MustParsePrefix("fd00::2/64")}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPathProbe(tc.pr, dataActivityStuckThreshold)
			if p == nil {
				if tc.want != nil {
					t.Fatal("no probe")
				}
				return
			}
			var got []netip.Addr
			for _, req := range p.requests {
				if len(req) != 28 || int(binary.BigEndian.Uint16(req[2:])) != len(req) || req[0] != 0x45 {
					t.Fatalf("malformed IPv4 header: % x", req)
				}
				// The checksum over a block that contains a right one is 0.
				if inetChecksum(req[:20]) != 0 || inetChecksum(req[20:]) != 0 {
					t.Errorf("wrong checksum: % x", req)
				}
				if ttl := req[8]; ttl != 1 {
					t.Errorf("TTL %d: the probe could get past the server", ttl)
				}
				if src := netip.AddrFrom4([4]byte(req[12:16])); src != local {
					t.Errorf("source %s, want %s", src, local)
				}
				if req[9] != l4ProtoICMP || req[20] != icmpEchoRequest {
					t.Errorf("not an echo request: % x", req)
				}
				got = append(got, netip.AddrFrom4([4]byte(req[16:20])))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("probes to %v, want %v", got, tc.want)
			}
		})
	}
}

// TestPathProbeNoteData verifies which inbound packets show that the server can hear
// us: those for us in particular, not those anybody on the tunnel gets.
func TestPathProbeNoteData(t *testing.T) {
	t.Parallel()
	pushed := func(ifconfig, topology string) proto.PushReply {
		pr, err := proto.ParsePushReply("PUSH_REPLY,ifconfig " + ifconfig + ",topology " + topology)
		if err != nil {
			t.Fatal(err)
		}
		return pr
	}
	subnet := pushed("10.8.0.6 255.255.255.0", "subnet")
	udpTo := func(a, b, c, d byte) []byte { return ipv4Packet(l4ProtoUDP, [4]byte{a, b, c, d}, 0, 0, 0, 0) }

	for name, tc := range map[string]struct {
		pr   proto.PushReply
		pkt  []byte
		want bool
	}{
		"to us":                      {subnet, udpTo(10, 8, 0, 6), true},
		"to a network behind us":     {subnet, udpTo(192, 168, 1, 255), true},
		"to us, IPv6":                {subnet, ipv6Packet(l4ProtoUDP, 0xfd), true},
		"not IP":                     {subnet, []byte("test-user-data"), true},
		"subnet broadcast":           {subnet, udpTo(10, 8, 0, 255), false},
		"limited broadcast":          {subnet, udpTo(255, 255, 255, 255), false},
		"to us, 240.0.0.0/4":         {pushed("240.0.0.6 255.255.255.0", "subnet"), udpTo(240, 0, 0, 6), true},
		"multicast":                  {subnet, udpTo(224, 0, 0, 251), false},
		"multicast, IPv6":            {subnet, ipv6Packet(l4ProtoICMPv6, 0xff), false},
		"to us, /32":                 {pushed("10.8.0.6 255.255.255.255", "subnet"), udpTo(10, 8, 0, 6), true},
		"to us, last byte 255, /16":  {pushed("10.8.0.255 255.255.0.0", "subnet"), udpTo(10, 8, 0, 255), true},
		"net30, second ifconfig arg": {pushed("10.8.0.6 10.8.0.5", "net30"), udpTo(10, 8, 0, 6), true},
	} {
		p := newPathProbe(tc.pr, dataActivityStuckThreshold)
		p.noteData(tc.pkt, 1)
		if got := p.heard.Load() == 1; got != tc.want {
			t.Errorf("%s: counts = %v, want %v", name, got, tc.want)
		}
	}
}

func TestPathProbeIsAnswer(t *testing.T) {
	t.Parallel()
	local, gateway := netip.MustParseAddr("10.8.0.6"), netip.MustParseAddr("10.8.0.1")
	p := newPathProbe(proto.PushReply{LocalIP: local, Gateway: gateway}, dataActivityStuckThreshold)
	p.id = 0x11223344
	probe := echoRequest(local, probeFarAddr, p.id)
	quote := func(typ byte, quoted []byte) []byte {
		return append([]byte{typ, 0, 0, 0, 0, 0, 0, 0}, quoted...)
	}

	for name, tc := range map[string]struct {
		pkt  []byte
		want bool
	}{
		"echo reply":                    {icmpFrom(gateway, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44), true},
		"echo reply with IP options":    {icmpFrom(gateway, 8, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44), true},
		"time exceeded":                 {icmpFrom(gateway, 0, quote(11, probe)...), true},
		"destination unreachable":       {icmpFrom(gateway, 0, quote(3, probe)...), true},
		"the probe itself":              {probe, true},
		"reply to the user's ping":      {icmpFrom(gateway, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x45), false},
		"user's ping timed out":         {icmpFrom(gateway, 0, quote(11, echoRequest(local, probeFarAddr, 7))...), false},
		"user's UDP refused":            {icmpFrom(gateway, 0, quote(3, ipv4Packet(l4ProtoUDP, [4]byte{1, 1, 1, 1}, 8, 0, 0, 0, 0x11, 0x22, 0x33, 0x44))...), false},
		"error about a reply, not ours": {icmpFrom(gateway, 0, quote(3, icmpFrom(local, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44))...), false},
		"other ICMP type":               {icmpFrom(gateway, 0, 13, 0, 0, 0, 0x11, 0x22, 0x33, 0x44), false},
		"UDP":                           {ipv4Packet(l4ProtoUDP, local.As4(), 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44), false},
		"IPv6":                          {ipv6Packet(l4ProtoICMP, 0xfd, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44), false},
		"not IP":                        {[]byte("test-user-data"), false},
	} {
		if got := p.isAnswer(tc.pkt); got != tc.want {
			t.Errorf("%s: isAnswer = %v, want %v", name, got, tc.want)
		}
		// Cut short, no packet may crash the read loop.
		for n := range tc.pkt {
			p.isAnswer(tc.pkt[:n:n])
		}
	}
}
