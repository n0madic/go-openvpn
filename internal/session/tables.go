// SPDX-License-Identifier: MPL-2.0

package session

import (
	"maps"
	"sync"
	"sync/atomic"

	"github.com/n0madic/go-openvpn/internal/data"
	"github.com/n0madic/go-openvpn/internal/reliable"
)

// slotTable owns up to two AEAD data Slots indexed by key-id. Inbound data is
// accepted on both during the transition window after a rekey. Two roles are
// tracked separately, because outbound data stays on the old key for a while
// after a rekey (see rekeyManager.finishTransition):
//   - active: the slot outbound data is sealed with;
//   - newest: the slot of the last finished key exchange. Its key-id is also the
//     one of the live control channel and the base for the next rekey.
type slotTable struct {
	mu     sync.RWMutex
	byKID  map[uint8]*data.Slot
	active atomic.Uint32 // key-id (0..7)
	newest atomic.Uint32 // key-id (0..7)
}

func newSlotTable() *slotTable {
	return &slotTable{byKID: make(map[uint8]*data.Slot)}
}

// Install registers a slot under its key-id as the newest one, next to the slot
// that was the newest until now. Older ones are dropped: the server has freed them
// by the time a further key exchange is finished (ssl.c, key_state_soft_reset). If
// makeActive is true, the slot also becomes the outbound target; otherwise that
// takes a later Activate.
func (t *slotTable) Install(s *data.Slot, makeActive bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	previous := t.NewestKID()
	maps.DeleteFunc(t.byKID, func(kid uint8, _ *data.Slot) bool { return kid != previous })
	t.byKID[s.KeyID] = s
	t.newest.Store(uint32(s.KeyID))
	if makeActive {
		t.active.Store(uint32(s.KeyID))
	}
}

// Activate makes s the outbound target and reports whether that changed
// anything. No-op unless s is the newest slot, so a late timer of an earlier
// rekey cannot move outbound back.
func (t *slotTable) Activate(s *data.Slot) bool {
	kid := uint32(s.KeyID)
	// Lock-free exit for the per-packet call in handleDataIn.
	if kid == t.active.Load() || kid != t.newest.Load() {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if kid != t.newest.Load() || t.byKID[s.KeyID] != s {
		return false
	}
	return t.active.Swap(kid) != kid
}

// RetireIf removes the slot for kid only if it is still the exact object the
// caller installed. Guards the fast-rekey wrap-around case: after 7 rekeys
// key-id values recycle, so a transition-window timer scheduled for an old
// slot must not evict a freshly-installed slot that happens to share the kid.
func (t *slotTable) RetireIf(kid uint8, want *data.Slot) {
	t.mu.Lock()
	if t.byKID[kid] == want {
		delete(t.byKID, kid)
	}
	t.mu.Unlock()
}

// Get returns the slot for the given key-id (nil if absent).
func (t *slotTable) Get(kid uint8) *data.Slot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.byKID[kid]
}

// Active returns the slot to use for outbound packets. A slot that ran out of
// packet-ids cannot seal anything more, so if there is a newer one, outbound
// moves to it right away.
func (t *slotTable) Active() *data.Slot {
	// One critical section for both reads: the old slot may be retired right
	// after outbound has left it.
	t.mu.RLock()
	slot := t.byKID[uint8(t.active.Load())]
	t.mu.RUnlock()
	if slot != nil && slot.SendPID() >= data.PacketIDRekeyThreshold {
		if newest := t.Newest(); newest != nil && newest != slot {
			t.Activate(newest)
			return newest
		}
	}
	return slot
}

// Newest returns the slot of the last finished key exchange.
func (t *slotTable) Newest() *data.Slot { return t.Get(t.NewestKID()) }

// NewestKID returns the key-id of the last finished key exchange.
func (t *slotTable) NewestKID() uint8 { return uint8(t.newest.Load()) }

// Retire removes the slot for the given key-id. No-op if absent.
func (t *slotTable) Retire(kid uint8) {
	t.mu.Lock()
	delete(t.byKID, kid)
	t.mu.Unlock()
}

// layerTable owns up to two reliable.Layers indexed by key-id. Each layer
// has its own writeLoop+tickLoop spawned at Install; both end when the layer
// is closed (which Retire does).
type layerTable struct {
	mu    sync.RWMutex
	byKID map[uint8]*reliable.Layer
}

func newLayerTable() *layerTable {
	return &layerTable{byKID: make(map[uint8]*reliable.Layer)}
}

// Install registers a layer, returning any different layer it displaced under
// the same key-id (nil if none) so the caller can Close it; an orphaned layer
// would leak its write/tick goroutines.
func (t *layerTable) Install(kid uint8, l *reliable.Layer) (displaced *reliable.Layer) {
	t.mu.Lock()
	if prev, ok := t.byKID[kid]; ok && prev != l {
		displaced = prev
	}
	t.byKID[kid] = l
	t.mu.Unlock()
	return displaced
}

// RetireIf removes and returns the layer for kid only if it is still the exact
// object the caller installed (nil otherwise). See slotTable.RetireIf.
func (t *layerTable) RetireIf(kid uint8, want *reliable.Layer) *reliable.Layer {
	t.mu.Lock()
	defer t.mu.Unlock()
	if l, ok := t.byKID[kid]; ok && l == want {
		delete(t.byKID, kid)
		return l
	}
	return nil
}

// Get returns the layer for the given key-id (nil if absent).
func (t *layerTable) Get(kid uint8) *reliable.Layer {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.byKID[kid]
}

// Retire removes the layer for the given key-id and returns it (or nil).
func (t *layerTable) Retire(kid uint8) *reliable.Layer {
	t.mu.Lock()
	l := t.byKID[kid]
	delete(t.byKID, kid)
	t.mu.Unlock()
	return l
}

// nextKeyID computes the next key-id per OpenVPN convention: increment mod 8,
// skipping 0 on wrap-around (key-id 0 is reserved for the initial hard
// reset).
func nextKeyID(cur uint8) uint8 {
	next := (cur + 1) & 0x07
	if next == 0 {
		next = 1
	}
	return next
}
