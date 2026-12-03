// SPDX-License-Identifier: MPL-2.0

package openvpn

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/n0madic/go-openvpn/internal/session"
)

// Endpoint is one candidate server for a multi-remote profile; see
// Config.Endpoints. The pkg/ovpn parser builds the list from the profile's
// `remote` lines when ParseOptions.AllRemotes is set.
type Endpoint struct {
	// Network is the transport for this endpoint: "udp", "udp4", "udp6",
	// "tcp", "tcp4" or "tcp6". With Config.DialTransport set it is only a
	// hint passed to the factory.
	Network string
	// RemoteAddr is host:port. With Config.DialTransport set it is only a
	// hint passed to the factory.
	RemoteAddr string
	// ServerName, when non-empty, replaces Config.TLSConfig.ServerName for
	// attempts against this endpoint — the name the server certificate is
	// verified against. Leave it empty when every endpoint shares one
	// certificate name (the common provider setup): the name in
	// Config.TLSConfig then applies unchanged.
	ServerName string
}

// String renders the endpoint as "network://addr" for logs and errors.
func (e Endpoint) String() string { return e.Network + "://" + e.RemoteAddr }

// defaultEndpointAttemptTimeout bounds one endpoint attempt when several
// endpoints are configured and Config.EndpointAttemptTimeout is zero. It must
// be finite: HandshakeTimeout defaults to "no timeout", so a blackholed UDP
// endpoint would otherwise stall the whole failover until the caller's
// context expires.
const defaultEndpointAttemptTimeout = 15 * time.Second

// endpointList returns the endpoints cfg asks to dial, in order. Without
// Config.Endpoints that is the single Network/RemoteAddr pair.
func (cfg *Config) endpointList() []Endpoint {
	if len(cfg.Endpoints) > 0 {
		return cfg.Endpoints
	}
	return []Endpoint{{Network: cfg.Network, RemoteAddr: cfg.RemoteAddr}}
}

// attemptTimeout resolves Config.EndpointAttemptTimeout for n endpoints:
// explicit positive wins, negative disables the cap, zero means the default
// for n > 1 and no cap for a single endpoint (the historical behaviour).
func (cfg *Config) attemptTimeout(n int) time.Duration {
	switch {
	case cfg.EndpointAttemptTimeout > 0:
		return cfg.EndpointAttemptTimeout
	case cfg.EndpointAttemptTimeout < 0:
		return 0
	case n > 1:
		return defaultEndpointAttemptTimeout
	}
	return 0
}

// forEndpoint returns a shallow copy of cfg aimed at ep: Network and
// RemoteAddr are replaced and, when ep.ServerName is set, TLSConfig is cloned
// with that ServerName. Certificate verification itself is never altered.
func (cfg *Config) forEndpoint(ep Endpoint) *Config {
	c := *cfg
	c.Endpoints = nil
	c.Network, c.RemoteAddr = ep.Network, ep.RemoteAddr
	if ep.ServerName != "" {
		tc := &tls.Config{}
		if cfg.TLSConfig != nil {
			tc = cfg.TLSConfig.Clone()
		}
		tc.ServerName = ep.ServerName
		c.TLSConfig = tc
	}
	return &c
}

// validateEndpoints rejects malformed Config.Endpoints before any socket is
// opened. With DialTransport set Network/RemoteAddr are only hints, so they
// are not checked.
func validateEndpoints(cfg *Config) error {
	if cfg.DialTransport != nil {
		return nil
	}
	for i, ep := range cfg.Endpoints {
		if ep.RemoteAddr == "" {
			return fmt.Errorf("openvpn: Endpoints[%d]: RemoteAddr required", i)
		}
		switch ep.Network {
		case "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6":
		default:
			return fmt.Errorf("openvpn: Endpoints[%d]: unsupported Network %q", i, ep.Network)
		}
	}
	return nil
}

// endpointDialer brings up one session against one endpoint. The production
// implementation is dialEndpoint; tests substitute scripted fakes.
type endpointDialer func(ctx context.Context, cfg *Config, ep Endpoint) (*session.Session, error)

// dialEndpoint is the production endpointDialer.
func dialEndpoint(ctx context.Context, cfg *Config, ep Endpoint) (*session.Session, error) {
	return dialSession(ctx, cfg.forEndpoint(ep))
}

// endpointsError aggregates the per-endpoint failures of one failed round.
// It unwraps to every cause, so errors.Is(err, ErrAuthFailed) and friends
// keep working.
type endpointsError struct{ errs []error }

func (e *endpointsError) Error() string {
	parts := make([]string, len(e.errs))
	for i, err := range e.errs {
		parts[i] = err.Error()
	}
	return strings.Join(parts, "; ")
}

func (e *endpointsError) Unwrap() []error { return e.errs }

// dialRound makes one pass over eps — starting at index start and wrapping —
// and returns the first session that comes up together with its index.
//
// Failures are per endpoint: a refused or blackholed socket, a handshake
// timeout and a TLS verification failure all just move on to the next
// endpoint (each attempt verifies the server certificate independently, so
// nothing is weakened; the failure stays in the aggregated error and the
// log). Two outcomes end the round early: ErrAuthFailed is terminal — the
// same credentials would fail on every endpoint and hammering providers
// leads to bans — and a cancelled ctx means the caller gave up, which says
// nothing about the endpoint, so the cursor start is returned unchanged.
//
// With a single endpoint the dialer's error is returned as-is, preserving
// the pre-failover error shapes.
func dialRound(ctx context.Context, cfg *Config, eps []Endpoint, start int, dial endpointDialer, log *slog.Logger) (*session.Session, int, error) {
	timeout := cfg.attemptTimeout(len(eps))
	var errs []error
	for i := range eps {
		idx := (start + i) % len(eps)
		ep := eps[idx]

		actx, cancel := ctx, context.CancelFunc(func() {})
		if timeout > 0 {
			actx, cancel = context.WithTimeout(ctx, timeout)
		}
		s, err := dial(actx, cfg, ep)
		cancel()
		if err == nil {
			return s, idx, nil
		}
		if len(eps) == 1 {
			return nil, start, err
		}

		errs = append(errs, fmt.Errorf("endpoint %s: %w", ep, err))
		if ctx.Err() != nil || errors.Is(err, ErrAuthFailed) {
			return nil, start, &endpointsError{errs}
		}
		log.Warn("endpoint failed, trying next",
			"endpoint", ep.String(), "index", idx, "of", len(eps), "err", err)
	}
	return nil, start, &endpointsError{errs}
}
