// SPDX-License-Identifier: MPL-2.0

package session

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/n0madic/go-openvpn/internal/control"
	"github.com/n0madic/go-openvpn/internal/data"
	"github.com/n0madic/go-openvpn/internal/proto"
	"github.com/n0madic/go-openvpn/internal/reliable"
)

// ErrRekeyRequired signals that the active data slot's packet-id counter has
// crossed the rekey threshold (or the renegotiation deadline has elapsed).
// Returned by the rekey watchdog when auto-rekey is not configured.
var ErrRekeyRequired = errors.New("session: rekey required")

// ErrRekeyInProgress is returned by Rekey when another rekey is already
// running.
var ErrRekeyInProgress = errors.New("session: rekey already in progress")

// rekeyTimeout bounds every rekey, whatever ctx the caller passes, because a
// stuck one also keeps all later ones out (ErrRekeyInProgress). The last
// retransmit of our SOFT_RESET leaves after 63s (reliable.MaxRetransmits); from
// there OpenVPN gives the key exchange hand-window, 60s by default.
const rekeyTimeout = 2 * time.Minute

// errRekeyTimeout is what a rekey fails with when rekeyTimeout ends it.
var errRekeyTimeout = fmt.Errorf("server did not finish the rekey within %s: %w", rekeyTimeout, context.DeadlineExceeded)

// renegRetryPause is how long to wait after a scheduled rekey that brought no new
// key. The key is overdue by then, so don't wait for a whole interval again. Each
// attempt logs a warning and takes up to rekeyTimeout, so don't hurry either.
const renegRetryPause = 5 * time.Minute

// rekeyState tracks the conditions under which a rekey must fire.
type rekeyState struct {
	keySince  time.Time     // when the current key was installed
	due       time.Time     // when to rekey, unless reneg is 0
	reneg     time.Duration // 0 disables time-based trigger
	triggered atomic.Bool
}

func newRekeyState(reneg time.Duration, clock func() time.Time) *rekeyState {
	if clock == nil {
		clock = time.Now
	}
	r := &rekeyState{reneg: reneg}
	r.Reset(clock())
	return r
}

// Check reports whether a rekey condition has been reached. Once true, it
// stays true (the atomic flag latches).
func (r *rekeyState) Check(slot *data.Slot, now time.Time) bool {
	if r.triggered.Load() {
		return true
	}
	if r.reneg > 0 && !now.Before(r.due) {
		r.triggered.Store(true)
		return true
	}
	if slot != nil && slot.Exhausted() {
		r.triggered.Store(true)
		return true
	}
	return false
}

// Trigger forces the rekey flag to true.
func (r *rekeyState) Trigger() { r.triggered.Store(true) }

// Reset clears the trigger so the watchdog can wait for the next interval.
// Called after a successful rekey.
func (r *rekeyState) Reset(now time.Time) {
	r.triggered.Store(false)
	r.keySince = now
	r.due = now.Add(r.reneg)
}

// Postpone clears the trigger after a rekey that brought no new key, and returns
// how long the watchdog now waits before it tries again.
func (r *rekeyState) Postpone(now time.Time) time.Duration {
	pause := min(r.reneg, renegRetryPause)
	r.triggered.Store(false)
	r.due = now.Add(pause)
	return pause
}

// autoRekeyOutcome classifies a scheduled PerformSoftReset result.
type autoRekeyOutcome int

const (
	// autoRekeyDone: the rekey succeeded; restart the renegotiation timer.
	autoRekeyDone autoRekeyOutcome = iota
	// autoRekeyConcurrent: another rekey (server-initiated or Client.Rekey)
	// was already running and will install fresh keys itself. Benign —
	// don't kill the session, only check back later in case it fails.
	autoRekeyConcurrent
	// autoRekeyShutdown: the session is closing (ErrClosed, or the worker
	// ctx was cancelled), or the failed rekey itself has cost it. Exit
	// quietly; a deliberate Close must not be relabelled as a RestartError.
	autoRekeyShutdown
	// autoRekeyRefused: the server did not accept the rekey, but the current
	// key is still good. Go on with it and ask again after renegRetryPause.
	autoRekeyRefused
	// autoRekeyFailed: there is no new key, and the current one is used up.
	autoRekeyFailed
)

// classifyAutoRekey maps PerformSoftReset's error onto the action
// rekeyWatch must take. shuttingDown reports whether the session (or the
// watch's own ctx) is already being torn down, keyExhausted whether nothing more
// can be sent on the current key.
func classifyAutoRekey(err error, shuttingDown, keyExhausted bool) autoRekeyOutcome {
	switch {
	case err == nil:
		return autoRekeyDone
	case errors.Is(err, ErrRekeyInProgress):
		return autoRekeyConcurrent
	case shuttingDown || errors.Is(err, ErrClosed):
		return autoRekeyShutdown
	case keyExhausted:
		return autoRekeyFailed
	default:
		return autoRekeyRefused
	}
}

// rekeyWatch fires PerformSoftReset when a rekey condition is reached. A rekey the
// server does not accept is no reason to restart a working session, so it is tried
// again after renegRetryPause, unless the current key is used up. PerformSoftReset
// itself takes care of one that fails after the server has accepted it.
//
// The renegotiation interval counts from the last key exchange, whoever started
// it (upstream: ks->established). Counting from our own rekeys only would fire
// a second one right after a server-initiated rekey, and OpenVPN 2.7.10+ refuses
// a rekey for up to 60s after the previous one.
func (s *Session) rekeyWatch(ctx context.Context, state *rekeyState) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	kid := s.slots.NewestKID()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if newest := s.slots.NewestKID(); newest != kid {
				kid = newest
				state.Reset(time.Now())
			}
			if !state.Check(s.slots.Newest(), time.Now()) {
				continue
			}
			err := s.rekeyMgr.PerformSoftReset(ctx)
			shuttingDown := ctx.Err() != nil || s.closed.Load() || s.CloseErr() != nil
			switch classifyAutoRekey(err, shuttingDown, s.slots.Newest().Exhausted()) {
			case autoRekeyDone:
				state.Reset(time.Now())
			case autoRekeyConcurrent:
				// The concurrent rekey installs the new keys, which restarts
				// the renegotiation timer above. Don't stack a second rekey
				// right behind it, but do come back if it fails.
				s.log.Debug("auto-rekey skipped: another rekey is in progress")
				state.Postpone(time.Now())
			case autoRekeyShutdown:
				return
			case autoRekeyRefused:
				now := time.Now()
				pause := state.Postpone(now)
				s.log.Warn("server did not accept the scheduled rekey, keeping the current key",
					"err", err, "key_age", now.Sub(state.keySince).Round(time.Second), "retry_in", pause)
			case autoRekeyFailed:
				s.log.Error("auto-rekey failed, closing session", "err", err)
				// Record a RestartError so CloseErr() is non-nil and
				// AutoReconnect (Client.sessionWatcher / maybeReconnect,
				// which key off *RestartError) re-dials — matching every
				// other watchdog close path. Without this a failed
				// scheduled rekey would be a silent death with no recovery.
				s.setCloseErr(&RestartError{Reason: "auto-rekey failed: " + err.Error()})
				_ = s.Close()
				return
			}
		}
	}
}

// rekeyManager serialises rekey operations on a Session.
type rekeyManager struct {
	s                *Session
	mu               sync.Mutex
	inProgress       bool
	transitionWindow time.Duration
	// endTransition stops the finishTransition of the last rekey. Used only while
	// inProgress is held.
	endTransition context.CancelFunc
}

func newRekeyManager(s *Session, transitionWindow time.Duration) *rekeyManager {
	if transitionWindow <= 0 {
		transitionWindow = defaultTransitionWindow
	}
	return &rekeyManager{s: s, transitionWindow: transitionWindow, endTransition: func() {}}
}

// defaultTransitionWindow is how long the old key is accepted after a rekey. The
// server may send on it for min(hand-window, reneg-sec/2), and hand-window is a
// server setting we don't learn. So take OpenVPN's own limit for the old key, the
// default of tran-window. It costs nothing: the next rekey drops the key anyway.
const defaultTransitionWindow = time.Hour

// maxOutboundHold caps how long outbound data stays on the old key after a
// rekey. Same as OpenVPN's default hand-window.
const maxOutboundHold = 60 * time.Second

// outboundHold returns how long to keep sending on the old key after a rekey.
// OpenVPN uses min(hand-window, reneg-sec/2) (ssl.c, auth_deferred_expire_window).
// The old slot is dropped after transitionWindow, so that is a limit too.
func outboundHold(reneg, transitionWindow time.Duration) time.Duration {
	hold := min(maxOutboundHold, transitionWindow)
	if reneg > 0 {
		hold = min(hold, reneg/2)
	}
	return hold
}

// PerformSoftReset executes a single soft-reset rekey cycle: creates a new
// reliable.Layer for the next key-id, runs P_CONTROL_SOFT_RESET_V1 + a fresh
// TLS handshake + KEY_METHOD 2 + TLS-EKM, installs the new data slot and retires
// the old control-channel layer. Outbound data moves to the new slot later, see
// finishTransition.
//
// Both client- and server-initiated rekeys converge on the same shared
// secret since both sides drive the same TLS handshake and EKM export.
// PUSH_REPLY is NOT re-sent — pushed options remain session-scoped.
//
// It takes rekeyTimeout at most. What a failure means depends on the server. If it
// has not accepted the SOFT_RESET, the session goes on with the current key and may
// rekey again later. If it has, it takes no control packets on the old key-id any
// more, so the session could neither rekey again nor hear from the server. It is
// closed with a RestartError then, even if it was only ctx that ended the rekey.
func (m *rekeyManager) PerformSoftReset(ctx context.Context) error {
	return m.softReset(ctx, false)
}

// AnswerSoftReset is PerformSoftReset for a rekey the server has started.
func (m *rekeyManager) AnswerSoftReset(ctx context.Context) error {
	return m.softReset(ctx, true)
}

func (m *rekeyManager) softReset(ctx context.Context, serverStarted bool) error {
	// Reject on already-closing sessions before doing any work. Without this
	// check, an externally-triggered rekey (Client.Rekey / Write-driven
	// forced rekey) that races with Close could lose the new layer's pumps
	// after s.workers has begun shutdown. Belt-and-suspenders: the retire
	// goroutine is also spawned outside s.workers, but this short-circuits
	// earlier.
	if m.s.closed.Load() {
		return ErrClosed
	}
	m.mu.Lock()
	if m.inProgress {
		m.mu.Unlock()
		return ErrRekeyInProgress
	}
	m.inProgress = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.inProgress = false
		m.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeoutCause(ctx, rekeyTimeout, errRekeyTimeout)
	defer cancel()

	s := m.s
	oldSlot := s.slots.Newest()
	oldKID := oldSlot.KeyID
	newKID := nextKeyID(oldKID)
	oldLayer := s.layers.Get(oldKID)
	s.log.Info("rekey starting", "old_kid", oldKID, "new_kid", newKID)

	// The server accepts a SOFT_RESET only after our last ACK of the previous key
	// exchange (ssl.c, S_GENERATED_KEYS). Until then it is a "key IDs out of sync"
	// error, which drops the client over TCP. That ACK may still be waiting for a
	// piggyback opportunity, so it has to be on the wire before we go on.
	// If the server has started this rekey, it has that ACK, and any other one on
	// the old key-id would be out of sync by now.
	if oldLayer != nil && !serverStarted {
		if err := oldLayer.FlushAcks(ctx); err != nil {
			return fmt.Errorf("rekey: flush ACKs: %w", err)
		}
	}
	// Outbound may still be held on the key before oldSlot. A soft reset makes
	// the server free that one (ssl.c, key_state_soft_reset).
	s.switchOutbound(oldSlot)

	// 1. Create new reliable.Layer for the new key-id.
	newLayer := reliable.New(reliable.Config{
		LocalSessionID: s.localSID,
		InitialKeyID:   newKID,
	})
	if oldLayer != nil {
		if sid, ok := oldLayer.RemoteSessionID(); ok {
			// Pre-seed remote SID so ACKs from the start are valid.
			newLayer.SetRemoteSessionID(sid)
		}
	}
	if displaced := s.layers.Install(newKID, newLayer); displaced != nil {
		// Not expected (a finished or failed rekey retires its layer), but
		// an orphan here would leak its write/tick goroutines.
		_ = displaced.Close()
	}
	if !s.startLayerPumps(newLayer) {
		// Close raced us: shutdown() calls workers.Shutdown before its
		// retire-all-layers loop, so a rejected pump means that loop may
		// already have run and missed newLayer. Retire it ourselves so the
		// half-attached layer (and any pump that did start) is torn down.
		s.retireLayerIf(newKID, newLayer)
		return ErrClosed
	}

	// 2-6. Run the key exchange on it.
	var newTLS *tls.Conn
	var newSlot *data.Slot
	if err := control.RunBound(ctx, newLayer, func() (err error) {
		newTLS, newSlot, err = s.negotiateRekey(ctx, newLayer)
		return err
	}); err != nil {
		s.retireLayer(newKID)
		err = fmt.Errorf("rekey: %w", err)
		// A Close during the rekey ends up here too and must not turn into a
		// restart.
		if newLayer.PeerSeen() && !s.closed.Load() {
			s.restartHalfwayRekeyed(oldKID, err)
		}
		return err
	}

	// 7. The new slot accepts inbound data from now on, and the new TLS conn
	// becomes the control channel for post-handshake server messages (RESTART,
	// INFO, EXIT). installTLSConn closes the previous conn which shuts down its
	// reader goroutine.
	//
	// The old layer must be retired BEFORE that: tls.Conn.Close writes a
	// close_notify alert, and a live old layer would send it as a control
	// packet on the old key-id. After a soft reset OpenVPN accepts control
	// packets on the new key-id only ("local/remote key IDs out of sync");
	// over UDP that is just logged, over TCP it is fatal and the server drops
	// the connection. The transition window covers data packets only.
	s.slots.Install(newSlot, false)
	s.retireLayer(oldKID)
	s.installTLSConn(newTLS)
	s.log.Info("rekey complete", "kid", newKID)

	// 8. Move outbound to the new slot and drop the old one in the background.
	m.startTransition(oldSlot, newSlot)
	return nil
}

// restartHalfwayRekeyed closes the session after a rekey that failed when the server
// had already moved to the new key-id.
func (s *Session) restartHalfwayRekeyed(oldKID uint8, err error) {
	const reason = "rekey failed after the server had accepted it"
	s.log.Warn(reason+", restarting the session", "err", err)
	s.setCloseErr(&RestartError{Reason: reason + ": " + err.Error()})
	// Close would send its EXIT on the old key-id, where the server takes nothing
	// any more, and wait for the ACK.
	s.retireLayer(oldKID)
	s.closeAsync(reason)
}

// startTransition runs finishTransition in the background, in place of the one of
// the previous rekey. Otherwise a server that rekeys every few seconds would pile
// them up for a whole transitionWindow.
//
// Deliberately NOT in s.workers: PerformSoftReset can be called from user
// goroutines (Client.Rekey, Write-driven forced rekey) that are not part of
// s.workers, so registering this here could race with shutdown's Wait.
// finishTransition self-terminates when s.ctx is done.
func (m *rekeyManager) startTransition(oldSlot, newSlot *data.Slot) {
	m.endTransition()
	ctx, cancel := context.WithCancel(m.s.ctx)
	m.endTransition = cancel
	go m.finishTransition(ctx, oldSlot, newSlot)
}

// negotiateRekey runs steps 2-6 of a soft reset over the layer of the new key-id:
// everything up to the data slot with the new keys. The caller cleans up the layer
// on error.
func (s *Session) negotiateRekey(ctx context.Context, layer *reliable.Layer) (*tls.Conn, *data.Slot, error) {
	// 2. Send the initial packet on the new layer: P_CONTROL_SOFT_RESET_V1.
	// This carries msg_pid 0 of the new reliable channel and signals the
	// server to start its own rekey handshake.
	if err := layer.SendHardReset(proto.PControlSoftResetV1); err != nil {
		return nil, nil, fmt.Errorf("send soft reset: %w", err)
	}

	// 3. Run a fresh TLS client handshake over the new layer.
	adapter := reliable.NewAdapter(layer, s.transport.LocalAddr(), s.transport.RemoteAddr())
	tlsConn := tls.Client(adapter, s.tlsConfig)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, nil, fmt.Errorf("TLS handshake: %w", err)
	}

	// 4. Exchange KEY_METHOD 2. No PUSH_REQUEST on rekey — server keeps
	// the previously pushed options.
	clientKM, err := buildRekeyClientKM(s)
	if err != nil {
		return nil, nil, err
	}
	cmBytes, err := proto.MarshalKeyMethod2(clientKM)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal KEY_METHOD 2: %w", err)
	}
	if _, err := tlsConn.Write(cmBytes); err != nil {
		return nil, nil, fmt.Errorf("write KEY_METHOD 2: %w", err)
	}
	// Erase the pre_master copies (struct + marshalled wire buffer) — see
	// the same pattern in control.Run().
	clear(clientKM.PreMaster[:])
	clear(cmBytes)
	if _, err := control.ReadKeyMethod2(tlsConn, true, false); err != nil {
		return nil, nil, fmt.Errorf("read server KEY_METHOD 2: %w", err)
	}

	// 5. Derive new data-channel keys via TLS-EKM on the new TLS session.
	cs := tlsConn.ConnectionState()
	mat, err := cs.ExportKeyingMaterial(control.ExportLabel, nil, control.DataKeyMaterialLen)
	if err != nil {
		return nil, nil, fmt.Errorf("TLS-EKM: %w", err)
	}
	defer clear(mat)
	keyLen, err := control.AEADKeyLen(s.cipher)
	if err != nil {
		return nil, nil, err
	}

	// 6. Build the new data slot.
	slot, err := data.NewSlot(data.SlotConfig{
		KeyID:   layer.KeyID(),
		PeerID:  s.peerID,
		Cipher:  s.cipher,
		SendKey: mat[0:keyLen],
		SendIV:  [data.ImplicitIVLen]byte(mat[64 : 64+data.ImplicitIVLen]),
		RecvKey: mat[128 : 128+keyLen],
		RecvIV:  [data.ImplicitIVLen]byte(mat[192 : 192+data.ImplicitIVLen]),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("build slot: %w", err)
	}
	return tlsConn, slot, nil
}

// finishTransition ends a rekey. The server installs the new key only after our
// last handshake ACK, or even later if it authenticates asynchronously, and
// drops data on it until then. So outbound data stays on the old key, which the
// server still accepts, until whichever comes first:
//   - the server sends data on the new key (handleDataIn);
//   - outboundHold has passed;
//   - the next rekey starts (PerformSoftReset);
//   - the old key runs out of packet-ids (slotTable.Active). Only then can the
//     packets sent before the server is ready be lost.
//
// The old slot keeps accepting inbound data for the whole transition window: the
// server holds on to the old key in the same way. The next rekey, once finished,
// takes over both jobs and cancels ctx. Both steps check the exact slot, since
// after a key-id wrap-around a later rekey may reuse its key-id.
func (m *rekeyManager) finishTransition(ctx context.Context, oldSlot, newSlot *data.Slot) {
	hold := outboundHold(m.s.cfg.Reneg, m.transitionWindow)
	if !sleepCtx(ctx, hold) {
		return
	}
	m.s.switchOutbound(newSlot)
	if !sleepCtx(ctx, m.transitionWindow-hold) {
		return
	}
	m.s.slots.RetireIf(oldSlot.KeyID, oldSlot)
}

// switchOutbound moves outbound data to slot if a rekey is waiting for that.
func (s *Session) switchOutbound(slot *data.Slot) {
	if s.slots.Activate(slot) {
		s.log.Info("outbound data switched to the new key", "kid", slot.KeyID)
	}
}

// sleepCtx waits for d and reports whether it passed before ctx was cancelled.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// retireLayer closes and removes a layer (no-op if absent).
func (s *Session) retireLayer(kid uint8) {
	if l := s.layers.Retire(kid); l != nil {
		_ = l.Close()
	}
}

// retireLayerIf closes and removes a layer only if the current holder is still
// the expected object (no-op otherwise).
func (s *Session) retireLayerIf(kid uint8, want *reliable.Layer) {
	if l := s.layers.RetireIf(kid, want); l != nil {
		_ = l.Close()
	}
}

// buildRekeyClientKM constructs the client-side KEY_METHOD 2 for a rekey.
// Identical to the initial one minus the peer-info (server already has it).
func buildRekeyClientKM(s *Session) (proto.KeyMethod2, error) {
	var km proto.KeyMethod2
	if _, err := rand.Read(km.PreMaster[:]); err != nil {
		return km, err
	}
	if _, err := rand.Read(km.Random1[:]); err != nil {
		return km, err
	}
	if _, err := rand.Read(km.Random2[:]); err != nil {
		return km, err
	}
	ciphersStr := strings.Join(s.cfg.Ciphers, ":")
	if ciphersStr == "" {
		ciphersStr = "AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM"
	}
	km.Options = strings.Join([]string{
		"V4",
		"dev-type tun",
		"link-mtu 1559",
		"tun-mtu 1500",
		"proto UDPv4",
		"cipher " + firstColonField(ciphersStr),
		"auth SHA256",
		"keysize 256",
		"key-method 2",
		"tls-client",
	}, ",")
	authUserPass := s.cfg.Username != "" || s.cfg.Password != ""
	km.AuthUserPass = authUserPass
	km.Username = s.cfg.Username
	km.Password = s.cfg.Password
	pi := proto.DefaultPeerInfo(ciphersStr)
	if s.cfg.PeerInfoVersion != "" {
		pi.Set("IV_VER", s.cfg.PeerInfoVersion)
	}
	// Carry the same peer-info extras (e.g. UV_* tokens) the initial
	// handshake advertised — some providers key per-session state on them.
	for k, v := range s.cfg.PeerInfoExtra {
		pi.Set(k, v)
	}
	km.PeerInfo = pi.Encode()
	return km, nil
}

func firstColonField(s string) string {
	head, _, _ := strings.Cut(s, ":")
	return head
}
