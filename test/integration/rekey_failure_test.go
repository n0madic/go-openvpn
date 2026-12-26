// SPDX-License-Identifier: MPL-2.0

//go:build integration

package integration_test

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/n0madic/go-openvpn"
)

// lossyTransport loses what the server sends on the control channel of a rekey.
type lossyTransport struct {
	openvpn.Transport
	loss *atomic.Int32
}

// What a lossyTransport loses on key-ids other than 0.
const (
	loseNothing int32 = iota
	loseTLS           // the server accepts the rekey and then seems to go silent
	loseControl       // the server seems to ignore the rekey
)

func (l lossyTransport) ReadPacket(ctx context.Context) ([]byte, error) {
	const (
		pControlSoftResetV1 = 3
		pControlV1          = 4
		pAckV1              = 5
	)
	for {
		p, err := l.Transport.ReadPacket(ctx)
		if err != nil || len(p) == 0 || p[0]&7 == 0 {
			return p, err
		}
		loss := l.loss.Load()
		switch p[0] >> 3 {
		case pControlV1:
			if loss != loseNothing {
				continue
			}
		case pControlSoftResetV1, pAckV1:
			if loss == loseControl {
				continue
			}
		}
		return p, nil
	}
}

// dialLossy connects over TCP, where the server drops the client for any control
// packet on a wrong key-id.
func dialLossy(ctx context.Context, t *testing.T, loss *atomic.Int32, autoReconnect bool, log slog.Handler) *openvpn.Client {
	t.Helper()
	cli, err := openvpn.Dial(ctx, &openvpn.Config{
		Network:    "tcp",
		RemoteAddr: tcpServerAddr,
		DialTransport: func(ctx context.Context, network, addr string) (openvpn.Transport, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return lossyTransport{openvpn.NewStreamTransport(c), loss}, nil
		},
		TLSConfig:     loadTLSConfig(t),
		TLSCryptV1:    loadTLSCrypt(t),
		AutoReconnect: autoReconnect,
		Logger:        slog.New(log),
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

// TestRealRekeyFailsAfterAccept verifies that a session whose rekey fails after the
// server has accepted it is replaced. Its control channel is dead: the server has
// left the old key-id.
func TestRealRekeyFailsAfterAccept(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var loss atomic.Int32
	cli := dialLossy(ctx, t, &loss, true, slog.DiscardHandler)
	reconnected := make(chan openvpn.PushReply, 1)
	defer cli.OnReconnect(func(pr openvpn.PushReply) {
		select {
		case reconnected <- pr:
		default:
		}
	})()

	loss.Store(loseTLS)
	rekeyCtx, cancelRekey := context.WithTimeout(ctx, 2*time.Second)
	defer cancelRekey()
	if err := cli.Rekey(rekeyCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Rekey: got %v, want a timeout", err)
	}
	loss.Store(loseNothing)

	select {
	case pr := <-reconnected:
		if !roundTripPing(t, cli.Tunnel(), pr, 1, 5*time.Second) {
			t.Fatal("no ICMP reply on the new session")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the session was not replaced")
	}
}

// TestRealRekeyAbortedBeforeAnswer verifies that a rekey aborted before the client
// learned that the server had accepted it is finished later: the server repeats its
// own SOFT_RESET until it gets an answer.
func TestRealRekeyAbortedBeforeAnswer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var loss atomic.Int32
	rekeys := &msgCounter{msg: "rekey complete"}
	cli := dialLossy(ctx, t, &loss, false, rekeys)
	pings := startPings(t, cli.Tunnel(), cli.PushedOptions())

	loss.Store(loseControl)
	rekeyCtx, cancelRekey := context.WithTimeout(ctx, time.Second)
	defer cancelRekey()
	if err := cli.Rekey(rekeyCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Rekey: got %v, want a timeout", err)
	}
	loss.Store(loseNothing)

	for rekeys.count.Load() == 0 {
		if ctx.Err() != nil {
			t.Fatal("the rekey was never finished")
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(time.Second)
	pings.checkNoLoss()
}
