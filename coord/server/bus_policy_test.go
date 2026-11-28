// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: BUSL-1.1
package server

import "testing"

// However many changes happen while a watcher is busy, one notice stays
// pending, so it cannot miss that the policy changed.
func TestBus_PolicyNoticeIsNotLost(t *testing.T) {
	b := NewBus()
	ch := b.SubscribePolicy("net")
	for range 200 {
		b.NotifyPolicy("net")
	}
	b.NotifyPolicy("other")
	if len(ch) != 1 {
		t.Fatalf("pending notices = %d, want 1", len(ch))
	}
	b.UnsubscribePolicy("net", ch)
	if len(b.policies) != 0 {
		t.Errorf("subscriptions left: %d", len(b.policies))
	}
}
