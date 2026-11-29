// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package nat

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func TestManager_RememberUsedIsBounded(t *testing.T) {
	m := &Manager{used: make(map[[32]byte][sha256.Size]byte)}
	id := func(i int) (out [32]byte) {
		binary.BigEndian.PutUint32(out[:], uint32(i))
		return out
	}
	for i := range usedMax + 10 {
		m.rememberUsed(id(i), [sha256.Size]byte{1})
	}
	if len(m.used) != usedMax {
		t.Fatalf("%d entries, want %d", len(m.used), usedMax)
	}
	// The newest is kept, and updating a known peer drops no other.
	last := id(usedMax + 9)
	m.rememberUsed(last, [sha256.Size]byte{2})
	if len(m.used) != usedMax || m.used[last] != [sha256.Size]byte{2} {
		t.Fatalf("update: %d entries, digest %v", len(m.used), m.used[last][0])
	}
}
