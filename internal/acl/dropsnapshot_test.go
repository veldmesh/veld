// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package acl

import (
	"testing"
	"time"
)

// "veld policy status" merges two counter sets. It used to deadlock.
func TestDropCounters_CombinedSnapshot(t *testing.T) {
	local, network := NewDropCounters(), NewDropCounters()
	var id [32]byte
	local.RecordDrop(id, ProtoTCP, 1, 0)
	network.RecordDrop(id, ProtoTCP, 2, 0)
	local.IncrementPeer(id)
	network.IncrementPeer(id)

	done := make(chan *DropCounters, 1)
	go func() { done <- local.CombinedSnapshot(network) }()
	var got *DropCounters
	select {
	case got = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("CombinedSnapshot did not return")
	}
	events := got.RecentDrops()
	if len(events) != 2 || events[0].Port != 1 || events[1].Port != 2 {
		t.Fatalf("recent drops = %+v, want ports 1 then 2", events)
	}
	if got.GetPeerDrops(id) != 2 {
		t.Errorf("peer drops = %d, want 2", got.GetPeerDrops(id))
	}
}

func TestDropCounters_RecentDropsOrderAfterWrap(t *testing.T) {
	dc := NewDropCounters()
	var id [32]byte
	for i := 1; i <= MaxRecentDrops+3; i++ {
		dc.RecordDrop(id, ProtoTCP, uint16(i), 0)
	}
	events := dc.RecentDrops()
	if len(events) != MaxRecentDrops || events[0].Port != 4 || events[len(events)-1].Port != MaxRecentDrops+3 {
		t.Fatalf("got %d events, first %d, last %d", len(events), events[0].Port, events[len(events)-1].Port)
	}
}
