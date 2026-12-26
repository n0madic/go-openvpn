// SPDX-License-Identifier: MPL-2.0

package session

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/n0madic/go-openvpn/internal/data"
	"github.com/n0madic/go-openvpn/internal/reliable"
)

func testSlot(t *testing.T, kid uint8) *data.Slot {
	t.Helper()
	key := make([]byte, 32) // AES-256-GCM key length
	s, err := data.NewSlot(data.SlotConfig{
		KeyID:   kid,
		Cipher:  "AES-256-GCM",
		SendKey: key,
		RecvKey: key,
	})
	if err != nil {
		t.Fatalf("NewSlot: %v", err)
	}
	return s
}

// TestSlotTableRetireIfIdentity verifies RetireIf only removes the exact slot
// object it was given. This guards the fast-rekey key-id wrap-around: after 7
// rekeys key-ids recycle, so a stale transition-window timer scheduled for an
// old slot must not evict a freshly-installed slot sharing that key-id.
func TestSlotTableRetireIfIdentity(t *testing.T) {
	t.Parallel()
	tbl := newSlotTable()
	old := testSlot(t, 1)
	tbl.Install(old, true)

	// A later rekey reuses key-id 1 with a brand-new slot.
	fresh := testSlot(t, 1)
	tbl.Install(fresh, true)

	// The old slot's transition-window timer fires — it must NOT evict the
	// fresh slot now living under the same key-id.
	tbl.RetireIf(1, old)
	if got := tbl.Get(1); got != fresh {
		t.Fatalf("RetireIf(old) evicted the fresh slot; got %p want %p", got, fresh)
	}

	// RetireIf with the current object does remove it.
	tbl.RetireIf(1, fresh)
	if got := tbl.Get(1); got != nil {
		t.Fatalf("RetireIf(fresh) did not remove; got %p", got)
	}
}

// TestLayerTableInstallDisplaced verifies Install returns the layer it evicts
// (so the caller can Close it, avoiding a write/tick goroutine leak on
// fast-rekey wrap-around) and that RetireIf is identity-checked.
func TestLayerTableInstallDisplaced(t *testing.T) {
	t.Parallel()
	tbl := newLayerTable()
	first := reliable.New(reliable.Config{InitialKeyID: 1})
	if displaced := tbl.Install(1, first); displaced != nil {
		t.Fatalf("first Install displaced %p, want nil", displaced)
	}
	second := reliable.New(reliable.Config{InitialKeyID: 1})
	if displaced := tbl.Install(1, second); displaced != first {
		t.Fatalf("Install displaced %p, want the first layer %p", displaced, first)
	}
	// A stale timer for `first` must not evict `second`.
	if got := tbl.RetireIf(1, first); got != nil {
		t.Fatalf("RetireIf(first) removed something after displacement: %p", got)
	}
	if got := tbl.Get(1); got != second {
		t.Fatalf("second layer gone after RetireIf(first); got %p", got)
	}
	if got := tbl.RetireIf(1, second); got != second {
		t.Fatalf("RetireIf(second) returned %p, want %p", got, second)
	}
	if got := tbl.Get(1); got != nil {
		t.Fatalf("layer still present after RetireIf(second); got %p", got)
	}
}

// exhaust winds a slot's packet-id counter to the point where Seal refuses to
// go on. The counter is private to package data; sealing 2^31 packets is not an
// option.
func exhaust(t *testing.T, s *data.Slot) {
	t.Helper()
	f := reflect.ValueOf(s).Elem().FieldByName("sendPID")
	(*atomic.Uint32)(unsafe.Pointer(f.UnsafeAddr())).Store(data.PacketIDRekeyThreshold)
	if _, err := s.Seal([]byte{1}); !errors.Is(err, data.ErrPacketIDExhausted) {
		t.Fatalf("Seal on an exhausted slot: %v", err)
	}
}

// TestSlotTableKeepsTwoGenerations verifies that a new slot pushes out all but the
// one before it, also across a key-id wrap-around.
func TestSlotTableKeepsTwoGenerations(t *testing.T) {
	t.Parallel()
	tbl := newSlotTable()
	previous := testSlot(t, 0)
	tbl.Install(previous, true)
	for range 20 {
		next := testSlot(t, nextKeyID(previous.KeyID))
		tbl.Install(next, false)
		if len(tbl.byKID) != 2 || tbl.Get(previous.KeyID) != previous || tbl.Get(next.KeyID) != next {
			t.Fatalf("kid %d installed after %d: table is %v", next.KeyID, previous.KeyID, tbl.byKID)
		}
		tbl.Activate(next)
		previous = next
	}
}

// TestSlotTableOutboundSwitch verifies how outbound follows a rekey: it stays on
// the old slot until Activate, and only the newest slot can be activated.
func TestSlotTableOutboundSwitch(t *testing.T) {
	t.Parallel()
	tbl := newSlotTable()
	s0, s1, s2 := testSlot(t, 0), testSlot(t, 1), testSlot(t, 2)
	tbl.Install(s0, true)

	tbl.Install(s1, false)
	if tbl.Active() != s0 || tbl.Newest() != s1 {
		t.Fatalf("after Install: active kid %d, newest kid %d, want 0 and 1", tbl.Active().KeyID, tbl.NewestKID())
	}
	if tbl.Activate(s0) || tbl.Active() != s0 {
		t.Fatal("Activate(old) changed something")
	}
	if !tbl.Activate(s1) || tbl.Active() != s1 {
		t.Fatal("Activate(newest) did not switch outbound")
	}
	if tbl.Activate(s1) {
		t.Fatal("second Activate reported a switch")
	}

	// Late timers of earlier rekeys must not interfere.
	tbl.Install(s2, false)
	if tbl.Activate(s1) || tbl.Activate(testSlot(t, 2)) || tbl.Active() != s1 {
		t.Fatal("Activate accepted a slot that is not the newest one")
	}
}

// TestSlotTableExhaustedSlotSwitches verifies that outbound does not wait for
// anything when the old slot runs out of packet-ids during the hold.
func TestSlotTableExhaustedSlotSwitches(t *testing.T) {
	t.Parallel()
	tbl := newSlotTable()
	old, next := testSlot(t, 0), testSlot(t, 1)
	tbl.Install(old, true)
	exhaust(t, old)
	if tbl.Active() != old {
		t.Fatal("no newer slot, yet Active left the exhausted one")
	}
	tbl.Install(next, false)
	if tbl.Active() != next {
		t.Fatal("Active kept an exhausted slot although there is a newer one")
	}
}

// TestExhaustedSlotUsesFinishedRekey verifies that a write which hits the
// packet-id limit during the hold takes the key that is already there instead
// of starting another rekey.
func TestExhaustedSlotUsesFinishedRekey(t *testing.T) {
	t.Parallel()
	s := &Session{ctx: t.Context(), log: slog.New(slog.DiscardHandler), slots: newSlotTable(), layers: newLayerTable()}
	s.rekeyMgr = newRekeyManager(s, 0)
	s.closed.Store(true) // any attempt to rekey fails with ErrClosed
	old, next := testSlot(t, 0), testSlot(t, 1)
	s.slots.Install(old, true)
	s.slots.Install(next, false)
	exhaust(t, old)
	got, err := s.rekeyForExhaustedSlot(old)
	if err != nil || got != next {
		t.Fatalf("got slot %p, err %v, want %p", got, err, next)
	}
}

func TestOutboundHold(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ reneg, window, want time.Duration }{
		{0, time.Minute, time.Minute},
		{time.Hour, time.Minute, time.Minute},
		{time.Hour, time.Hour, maxOutboundHold},
		{30 * time.Second, time.Minute, 15 * time.Second},
		{0, time.Second, time.Second},
	} {
		if got := outboundHold(tc.reneg, tc.window); got != tc.want {
			t.Errorf("outboundHold(%s, %s) = %s, want %s", tc.reneg, tc.window, got, tc.want)
		}
	}
}

// TestFinishTransition verifies that the old slot is never dropped while it is
// still the outbound one, even with the shortest transition window.
func TestFinishTransition(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Session{ctx: ctx, log: slog.New(slog.DiscardHandler), slots: newSlotTable()}
	old, next := testSlot(t, 0), testSlot(t, 1)
	s.slots.Install(old, true)
	s.slots.Install(next, false)

	done := make(chan struct{})
	go func() {
		defer close(done)
		newRekeyManager(s, 50*time.Millisecond).finishTransition(ctx, old, next)
	}()
	for finished := false; !finished; {
		select {
		case <-done:
			finished = true
		default:
		}
		if s.slots.Active() == nil {
			t.Fatal("no outbound slot during the transition")
		}
	}
	if s.slots.Active() != next || s.slots.Get(0) != nil {
		t.Fatal("transition did not end on the new slot alone")
	}
}

// TestStartTransitionReplacesPrevious verifies that the transition of a rekey ends
// with the next rekey and doesn't sit out its window.
func TestStartTransitionReplacesPrevious(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &Session{ctx: t.Context(), log: slog.New(slog.DiscardHandler), slots: newSlotTable()}
		m := newRekeyManager(s, 0)
		s0, s1, s2 := testSlot(t, 0), testSlot(t, 1), testSlot(t, 2)
		s.slots.Install(s0, true)
		s.slots.Install(s1, false)
		m.startTransition(s0, s1)
		s.slots.Install(s2, false)
		m.startTransition(s1, s2)

		// Put s0 back: a transition that is still running would drop it.
		s.slots.mu.Lock()
		s.slots.byKID[0] = s0
		s.slots.mu.Unlock()
		time.Sleep(2 * defaultTransitionWindow)
		if s.slots.Get(0) != s0 {
			t.Error("the first transition was still running after the next rekey")
		}
		if s.slots.Get(1) != nil || s.slots.Active() != s2 {
			t.Error("the second transition did not finish")
		}
	})
}
