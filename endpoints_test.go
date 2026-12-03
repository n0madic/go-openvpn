// SPDX-License-Identifier: MPL-2.0

package openvpn

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn/internal/session"
)

var (
	epA = Endpoint{Network: "udp", RemoteAddr: "a.example:1194"}
	epB = Endpoint{Network: "tcp", RemoteAddr: "b.example:443"}
	epC = Endpoint{Network: "udp", RemoteAddr: "c.example:1194"}
)

// scriptedDialer is an endpointDialer that fails or succeeds per endpoint and
// records the order of attempts. An endpoint with no scripted error succeeds.
type scriptedDialer struct {
	errs  map[string]error
	calls []string
	// onCall, if set, runs inside every attempt with that attempt's context.
	onCall func(ctx context.Context, ep Endpoint) error
}

func (d *scriptedDialer) dial(ctx context.Context, _ *Config, ep Endpoint) (*session.Session, error) {
	d.calls = append(d.calls, ep.String())
	if d.onCall != nil {
		if err := d.onCall(ctx, ep); err != nil {
			return nil, err
		}
	}
	if err := d.errs[ep.String()]; err != nil {
		return nil, err
	}
	return &session.Session{}, nil
}

var discardLog = slog.New(slog.DiscardHandler)

func TestDialRoundStartsAtCursorAndWraps(t *testing.T) {
	t.Parallel()

	d := &scriptedDialer{errs: map[string]error{
		epB.String(): errors.New("b down"),
		epC.String(): errors.New("c down"),
	}}
	s, idx, err := dialRound(context.Background(), &Config{}, []Endpoint{epA, epB, epC}, 1, d.dial, discardLog)
	if err != nil {
		t.Fatalf("dialRound: %v", err)
	}
	if s == nil || idx != 0 {
		t.Fatalf("got session=%v idx=%d, want a session on index 0", s, idx)
	}
	want := []string{epB.String(), epC.String(), epA.String()}
	if !equalStrings(d.calls, want) {
		t.Fatalf("attempt order = %v, want %v (start at cursor, wrap around)", d.calls, want)
	}
}

func TestDialRoundStopsAtFirstSuccess(t *testing.T) {
	t.Parallel()

	d := &scriptedDialer{}
	_, idx, err := dialRound(context.Background(), &Config{}, []Endpoint{epA, epB}, 0, d.dial, discardLog)
	if err != nil || idx != 0 {
		t.Fatalf("idx=%d err=%v, want idx 0, nil", idx, err)
	}
	if len(d.calls) != 1 {
		t.Fatalf("dialled %v, want only the first endpoint", d.calls)
	}
}

// TestDialRoundSingleEndpointKeepsErrorShape guards the historical contract:
// with one endpoint the dialer's error comes back unwrapped.
func TestDialRoundSingleEndpointKeepsErrorShape(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("proxy unreachable")
	d := &scriptedDialer{errs: map[string]error{epA.String(): sentinel}}
	_, _, err := dialRound(context.Background(), &Config{}, []Endpoint{epA}, 0, d.dial, discardLog)
	if err != sentinel { //nolint:errorlint // identity is the point: no wrapping allowed
		t.Fatalf("error = %#v, want the dialer's error unchanged", err)
	}
}

func TestDialRoundAggregatesFailures(t *testing.T) {
	t.Parallel()

	errA, errB := errors.New("a refused"), errors.New("b handshake timeout")
	d := &scriptedDialer{errs: map[string]error{epA.String(): errA, epB.String(): errB}}
	_, idx, err := dialRound(context.Background(), &Config{}, []Endpoint{epA, epB}, 0, d.dial, discardLog)
	if err == nil {
		t.Fatal("expected an error when every endpoint fails")
	}
	if idx != 0 {
		t.Errorf("cursor = %d after a failed round, want it unchanged (0)", idx)
	}
	if !errors.Is(err, errA) || !errors.Is(err, errB) {
		t.Errorf("aggregated error %q must unwrap to every cause", err)
	}
	for _, ep := range []Endpoint{epA, epB} {
		if !strings.Contains(err.Error(), ep.String()) {
			t.Errorf("error %q does not name endpoint %s", err, ep)
		}
	}
}

// TestDialRoundAuthFailedIsTerminal: the same credentials fail everywhere, so
// the round must stop instead of trying (and hammering) the other endpoints.
func TestDialRoundAuthFailedIsTerminal(t *testing.T) {
	t.Parallel()

	d := &scriptedDialer{errs: map[string]error{
		epA.String(): errors.New("a down"),
		epB.String(): ErrAuthFailed,
	}}
	_, _, err := dialRound(context.Background(), &Config{}, []Endpoint{epA, epB, epC}, 0, d.dial, discardLog)
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("error = %v, want ErrAuthFailed", err)
	}
	if !equalStrings(d.calls, []string{epA.String(), epB.String()}) {
		t.Fatalf("attempts = %v, want to stop after the AUTH_FAILED endpoint", d.calls)
	}
}

// TestDialRoundCancelKeepsCursor: a cancelled context means the caller gave
// up — it says nothing about the endpoint, so no further endpoint is tried and
// the cursor does not move.
func TestDialRoundCancelKeepsCursor(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	d := &scriptedDialer{onCall: func(ctx context.Context, _ Endpoint) error {
		cancel()
		return ctx.Err()
	}}
	_, idx, err := dialRound(ctx, &Config{}, []Endpoint{epA, epB}, 1, d.dial, discardLog)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if idx != 1 {
		t.Errorf("cursor = %d, want it unchanged (1)", idx)
	}
	if len(d.calls) != 1 {
		t.Errorf("attempts = %v, want exactly one before giving up", d.calls)
	}
}

// TestDialRoundAttemptTimeoutMovesOn: a blackholed endpoint costs one bounded
// attempt, then the next endpoint is tried — with the caller's ctx untouched.
func TestDialRoundAttemptTimeoutMovesOn(t *testing.T) {
	t.Parallel()

	const attempt = 50 * time.Millisecond
	d := &scriptedDialer{onCall: func(ctx context.Context, ep Endpoint) error {
		if ep == epA { // blackhole: only the per-attempt deadline ends it
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}}
	start := time.Now()
	_, idx, err := dialRound(context.Background(), &Config{EndpointAttemptTimeout: attempt},
		[]Endpoint{epA, epB}, 0, d.dial, discardLog)
	if err != nil || idx != 1 {
		t.Fatalf("idx=%d err=%v, want failover to index 1", idx, err)
	}
	if elapsed := time.Since(start); elapsed < attempt || elapsed > 5*time.Second {
		t.Errorf("elapsed %v, want about one attempt timeout (%v)", elapsed, attempt)
	}
}

func TestAttemptTimeoutResolution(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		cfg  time.Duration
		n    int
		want time.Duration
	}{
		{"single endpoint, unset: no cap (historical)", 0, 1, 0},
		{"several endpoints, unset: default", 0, 3, defaultEndpointAttemptTimeout},
		{"explicit wins", 2 * time.Second, 3, 2 * time.Second},
		{"explicit applies to a single endpoint too", 2 * time.Second, 1, 2 * time.Second},
		{"negative disables the cap", -1, 3, 0},
	}
	for _, tc := range cases {
		if got := (&Config{EndpointAttemptTimeout: tc.cfg}).attemptTimeout(tc.n); got != tc.want {
			t.Errorf("%s: attemptTimeout = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestForEndpoint(t *testing.T) {
	t.Parallel()

	base := &tls.Config{ServerName: "shared.example", MinVersion: tls.VersionTLS12}
	cfg := &Config{
		Network: "udp", RemoteAddr: "orig:1", TLSConfig: base,
		Endpoints: []Endpoint{epA, epB}, Username: "u",
	}

	t.Run("empty ServerName shares the TLS config untouched", func(t *testing.T) {
		got := cfg.forEndpoint(epB)
		if got.Network != "tcp" || got.RemoteAddr != "b.example:443" {
			t.Errorf("target = %s/%s, want tcp/b.example:443", got.Network, got.RemoteAddr)
		}
		if got.TLSConfig != base {
			t.Error("TLSConfig was cloned though the endpoint carries no ServerName")
		}
		if got.Endpoints != nil || got.Username != "u" {
			t.Errorf("Endpoints=%v Username=%q, want nil and the original value", got.Endpoints, got.Username)
		}
	})

	t.Run("ServerName clones and does not mutate the original", func(t *testing.T) {
		ep := Endpoint{Network: "udp", RemoteAddr: "x:1", ServerName: "x.example"}
		got := cfg.forEndpoint(ep)
		if got.TLSConfig == base || got.TLSConfig.ServerName != "x.example" {
			t.Errorf("TLSConfig not cloned with the endpoint name: %#v", got.TLSConfig)
		}
		if got.TLSConfig.MinVersion != tls.VersionTLS12 {
			t.Error("clone lost the original TLS settings")
		}
		if base.ServerName != "shared.example" {
			t.Errorf("original ServerName mutated to %q", base.ServerName)
		}
	})

	t.Run("original Config is left alone", func(t *testing.T) {
		cfg.forEndpoint(epB)
		if cfg.Network != "udp" || cfg.RemoteAddr != "orig:1" || len(cfg.Endpoints) != 2 {
			t.Errorf("original Config mutated: %+v", cfg)
		}
	})
}

func TestValidateEndpoints(t *testing.T) {
	t.Parallel()

	noop := func(context.Context, string, string) (Transport, error) { return nil, nil }
	cases := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{"valid mixed", Config{Endpoints: []Endpoint{epA, epB}}, ""},
		{"none is fine", Config{}, ""},
		{"empty address", Config{Endpoints: []Endpoint{{Network: "udp"}}}, "Endpoints[0]: RemoteAddr required"},
		{"bad network", Config{Endpoints: []Endpoint{epA, {Network: "sctp", RemoteAddr: "x:1"}}}, `Endpoints[1]: unsupported Network "sctp"`},
		{"hints only with DialTransport", Config{DialTransport: noop, Endpoints: []Endpoint{{}}}, ""},
	}
	for _, tc := range cases {
		err := validateEndpoints(&tc.cfg)
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantErr)
		}
	}
}

// reconnectClient builds a Client wired for reconnectInstall with a scripted
// dialer: no failed session (nil) and no installed one, so nothing real is
// closed.
func reconnectClient(t *testing.T, cfg *Config, endpoints []Endpoint, d *scriptedDialer) *Client {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &Client{cfg: cfg, log: discardLog, endpoints: endpoints, dial: d.dial, ctx: ctx, cancel: cancel}
}

func TestReconnectFailsOverAndSticks(t *testing.T) {
	t.Parallel()

	d := &scriptedDialer{errs: map[string]error{epA.String(): errors.New("a down")}}
	c := reconnectClient(t, &Config{}, []Endpoint{epA, epB}, d)

	if _, err := c.reconnectInstall(context.Background(), nil, 0); err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	if got := c.Endpoint(); got != epB {
		t.Fatalf("Endpoint() = %v after A failed, want %v", got, epB)
	}
	if !equalStrings(d.calls, []string{epA.String(), epB.String()}) {
		t.Fatalf("attempts = %v, want A then B", d.calls)
	}

	// The next reconnect starts at the endpoint that worked (B), so a healthy
	// session is not bounced back through the dead one.
	d.calls = nil
	c.s = nil // pretend the previous session is gone, as after a failure
	if _, err := c.reconnectInstall(context.Background(), nil, 0); err != nil {
		t.Fatalf("second reconnect: %v", err)
	}
	if !equalStrings(d.calls, []string{epB.String()}) || c.Endpoint() != epB {
		t.Fatalf("second reconnect attempts = %v, Endpoint = %v, want only B", d.calls, c.Endpoint())
	}
}

// TestReconnectCountsRoundsNotEndpoints: ReconnectMaxAttempts bounds full
// passes over the endpoint list, so a single endpoint behaves as before while
// N endpoints are each tried once per attempt.
func TestReconnectCountsRoundsNotEndpoints(t *testing.T) {
	t.Parallel()

	d := &scriptedDialer{errs: map[string]error{
		epA.String(): errors.New("a down"),
		epB.String(): errors.New("b down"),
	}}
	c := reconnectClient(t, &Config{ReconnectMaxAttempts: 2}, []Endpoint{epA, epB}, d)

	_, err := c.reconnectInstall(context.Background(), nil, 0)
	if !errors.Is(err, ErrReconnectGaveUp) {
		t.Fatalf("error = %v, want ErrReconnectGaveUp", err)
	}
	if len(d.calls) != 4 {
		t.Fatalf("dial attempts = %v, want 2 rounds x 2 endpoints", d.calls)
	}
}

// TestReconnectAuthFailedIsTerminalAcrossEndpoints: AUTH_FAILED must surface
// immediately, with no further endpoints and no further rounds.
func TestReconnectAuthFailedIsTerminalAcrossEndpoints(t *testing.T) {
	t.Parallel()

	d := &scriptedDialer{errs: map[string]error{epA.String(): ErrAuthFailed}}
	c := reconnectClient(t, &Config{}, []Endpoint{epA, epB}, d)

	_, err := c.reconnectInstall(context.Background(), nil, 0)
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("error = %v, want ErrAuthFailed", err)
	}
	if len(d.calls) != 1 {
		t.Fatalf("dial attempts = %v, want exactly one", d.calls)
	}
}

func TestEndpointWithoutList(t *testing.T) {
	t.Parallel()

	c := &Client{cfg: &Config{Network: "udp", RemoteAddr: "solo:1194"}}
	if got, want := c.Endpoint(), (Endpoint{Network: "udp", RemoteAddr: "solo:1194"}); got != want {
		t.Fatalf("Endpoint() = %v, want %v", got, want)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
