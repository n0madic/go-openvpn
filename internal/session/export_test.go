// SPDX-License-Identifier: MPL-2.0

package session

import "testing"

// ExhaustActiveSlot makes the next Write rekey first, as if the packet-ids of the
// current key had run out.
func ExhaustActiveSlot(t *testing.T, s *Session) {
	t.Helper()
	exhaust(t, s.slots.Active())
}

// RenegRetryPause is renegRetryPause.
const RenegRetryPause = renegRetryPause
