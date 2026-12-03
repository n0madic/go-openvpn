// SPDX-License-Identifier: MPL-2.0

package ovpn

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/n0madic/go-openvpn"
)

// remotesConfigSrc builds a tls-auth profile with the given remote lines and
// no verify-x509-name, so server identity comes from the remotes themselves.
func remotesConfigSrc(remotes, extra string) string {
	return "client\ndev tun\nproto udp\n" + remotes + extra +
		"\n<tls-auth>" + tlsCryptInline() + "</tls-auth>\n"
}

func endpointAddrs(eps []openvpn.Endpoint) []string {
	out := make([]string, len(eps))
	for i, e := range eps {
		out[i] = e.Network + "://" + e.RemoteAddr
	}
	return out
}

const threeHostRemotes = "remote a.example 1194 udp\nremote b.example 443 tcp\nremote c.example 1195\n"

func TestAllRemotesOffKeepsSingleEndpoint(t *testing.T) {
	t.Parallel()

	p, err := Parse(strings.NewReader(remotesConfigSrc(threeHostRemotes, "")), nil)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Config.Endpoints != nil {
		t.Fatalf("Endpoints = %v without AllRemotes, want nil (single-remote behaviour)", p.Config.Endpoints)
	}
	if p.Config.RemoteAddr != "a.example:1194" || len(p.Remotes) != 3 {
		t.Errorf("RemoteAddr=%q Remotes=%d, want the first remote and all three listed", p.Config.RemoteAddr, len(p.Remotes))
	}
}

func TestAllRemotesBuildsOrderedEndpoints(t *testing.T) {
	t.Parallel()

	p, err := Parse(strings.NewReader(remotesConfigSrc(threeHostRemotes, "")), &ParseOptions{AllRemotes: true})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	// File order; per-remote proto wins, the global `proto udp` is the fallback.
	want := []string{"udp://a.example:1194", "tcp://b.example:443", "udp://c.example:1195"}
	if got := endpointAddrs(p.Config.Endpoints); !slices.Equal(got, want) {
		t.Fatalf("Endpoints = %v, want %v", got, want)
	}
	// Each hostname remote is verified against its own name.
	for i, name := range []string{"a.example", "b.example", "c.example"} {
		if got := p.Config.Endpoints[i].ServerName; got != name {
			t.Errorf("Endpoints[%d].ServerName = %q, want %q", i, got, name)
		}
	}
	if p.Config.RemoteAddr != "a.example:1194" || p.Config.Network != "udp" {
		t.Errorf("Config.Network/RemoteAddr = %q/%q, want the picked remote for compatibility",
			p.Config.Network, p.Config.RemoteAddr)
	}
}

func TestAllRemotesSingleRemoteHasNoList(t *testing.T) {
	t.Parallel()

	p, err := Parse(strings.NewReader(remotesConfigSrc("remote only.example 1194\n", "")), &ParseOptions{AllRemotes: true})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Config.Endpoints != nil {
		t.Fatalf("Endpoints = %v for a one-remote profile, want nil (nothing to fail over to)", p.Config.Endpoints)
	}
}

func TestAllRemotesRandomPutsPickedFirstAndKeepsAll(t *testing.T) {
	t.Parallel()

	src := remotesConfigSrc(threeHostRemotes, "remote-random\n")
	for range 20 { // enough draws to see different picks; the invariants hold for every one
		p, err := Parse(strings.NewReader(src), &ParseOptions{AllRemotes: true})
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		got := endpointAddrs(p.Config.Endpoints)
		if got[0] != p.Config.Network+"://"+p.Config.RemoteAddr {
			t.Fatalf("first endpoint %s is not the picked remote %s/%s", got[0], p.Config.Network, p.Config.RemoteAddr)
		}
		sorted := slices.Sorted(slices.Values(got))
		want := []string{"tcp://b.example:443", "udp://a.example:1194", "udp://c.example:1195"}
		if !slices.Equal(sorted, want) {
			t.Fatalf("endpoints %v are not a permutation of the three remotes", got)
		}
	}
}

func TestAllRemotesPickRemoteFirstThenFileOrder(t *testing.T) {
	t.Parallel()

	pickLast := func(rs []Remote) Remote { return rs[len(rs)-1] }
	p, err := Parse(strings.NewReader(remotesConfigSrc(threeHostRemotes, "remote-random\n")),
		&ParseOptions{AllRemotes: true, PickRemote: pickLast})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	// An explicit PickRemote disables shuffling: the caller owns the policy.
	want := []string{"udp://c.example:1195", "udp://a.example:1194", "tcp://b.example:443"}
	if got := endpointAddrs(p.Config.Endpoints); !slices.Equal(got, want) {
		t.Fatalf("Endpoints = %v, want %v", got, want)
	}
}

func TestAllRemotesExplicitNameIsShared(t *testing.T) {
	t.Parallel()

	for name, opt := range map[string]*ParseOptions{
		"verify-x509-name":   {AllRemotes: true},
		"ServerNameOverride": {AllRemotes: true, ServerNameOverride: "shared.example"},
	} {
		extra := ""
		wantName := "shared.example"
		if name == "verify-x509-name" {
			extra = "verify-x509-name shared.example name\n"
		}
		p, err := Parse(strings.NewReader(remotesConfigSrc(threeHostRemotes, extra)), opt)
		if err != nil {
			t.Fatalf("%s: Parse: %v", name, err)
		}
		if p.Config.TLSConfig.ServerName != wantName {
			t.Errorf("%s: TLSConfig.ServerName = %q, want %q", name, p.Config.TLSConfig.ServerName, wantName)
		}
		for i, ep := range p.Config.Endpoints {
			if ep.ServerName != "" {
				t.Errorf("%s: Endpoints[%d].ServerName = %q, want empty (the shared name applies)", name, i, ep.ServerName)
			}
		}
	}
}

// TestAllRemotesNeverWeakensIdentity pins the TLS-identity rules: a hostname /
// IP-literal mix without an explicit name is refused outright (a single TLS
// policy cannot give the hostname remotes a name and the IP ones none), and
// all-IP profiles still need the explicit opt-in they need today.
func TestAllRemotesNeverWeakensIdentity(t *testing.T) {
	t.Parallel()

	mixed := "remote a.example 1194\nremote 192.0.2.7 1194\n"
	allIP := "remote 192.0.2.7 1194\nremote 192.0.2.8 1194\n"

	t.Run("mixed is refused even with AllowNoServerIdentity", func(t *testing.T) {
		_, err := Parse(strings.NewReader(remotesConfigSrc(mixed, "")),
			&ParseOptions{AllRemotes: true, AllowNoServerIdentity: true})
		if !errors.Is(err, ErrNoServerIdentity) || !strings.Contains(err.Error(), "mixes") {
			t.Fatalf("error = %v, want ErrNoServerIdentity naming the hostname/IP mix", err)
		}
	})
	t.Run("mixed is fine with an explicit name", func(t *testing.T) {
		p, err := Parse(strings.NewReader(remotesConfigSrc(mixed, "")),
			&ParseOptions{AllRemotes: true, ServerNameOverride: "shared.example"})
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if len(p.Config.Endpoints) != 2 {
			t.Fatalf("Endpoints = %v, want 2", p.Config.Endpoints)
		}
	})
	t.Run("all IP without opt-in is refused", func(t *testing.T) {
		_, err := Parse(strings.NewReader(remotesConfigSrc(allIP, "")), &ParseOptions{AllRemotes: true})
		if !errors.Is(err, ErrNoServerIdentity) {
			t.Fatalf("error = %v, want ErrNoServerIdentity", err)
		}
	})
	t.Run("all IP with opt-in carries no per-endpoint names", func(t *testing.T) {
		p, err := Parse(strings.NewReader(remotesConfigSrc(allIP, "")),
			&ParseOptions{AllRemotes: true, AllowNoServerIdentity: true})
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		for i, ep := range p.Config.Endpoints {
			if ep.ServerName != "" {
				t.Errorf("Endpoints[%d].ServerName = %q, want empty", i, ep.ServerName)
			}
		}
	})
}
