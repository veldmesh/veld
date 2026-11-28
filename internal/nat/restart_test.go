// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package nat_test

import (
	"context"
	"encoding/hex"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/veldmesh/veld/internal/crypto"
	"github.com/veldmesh/veld/internal/nat"
	"github.com/veldmesh/veld/internal/peer"
)

// natNode is one run of a daemon's NAT manager. Killing it stops what it
// sends, as ending the process would.
type natNode struct {
	id    *crypto.Identity
	mgr   *nat.Manager
	tbl   *peer.Table
	found chan netip.AddrPort
	port  uint16
	dead  atomic.Bool
	sent  atomic.Pointer[[]byte] // the last signal n sent
}

func newNATNode(t *testing.T, id *crypto.Identity) *natNode {
	t.Helper()
	conn, port := makeUDPConn(t)
	n := &natNode{id: id, tbl: peer.New(), port: port, found: make(chan netip.AddrPort, 8)}
	n.mgr = nat.New(conn, port, "", id, n.tbl)
	n.mgr.OnEndpointDiscovered = func(_ [32]byte, ep netip.AddrPort) { n.found <- ep }
	go pumpProbes(conn, n.mgr)
	return n
}

// negotiate starts n's side towards other, delivering signals directly.
func (n *natNode) negotiate(t *testing.T, other *natNode) {
	t.Helper()
	entry := entryFor(other.id, netip.MustParseAddr("10.0.0.9"))
	n.tbl.Upsert(entry)
	from := hex.EncodeToString(n.id.Ed25519Public)
	n.mgr.Start(context.Background(), entry, func(p []byte) error {
		n.sent.Store(&p)
		if !n.dead.Load() && !other.dead.Load() {
			other.mgr.DeliverSignal(from, p)
		}
		return nil
	})
}

func (n *natNode) mustFind(t *testing.T, what string, port uint16) {
	t.Helper()
	select {
	case ep := <-n.found:
		if ep.Port() != port {
			t.Fatalf("%s: found port %d, want %d", what, ep.Port(), port)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: no path found", what)
	}
}

// A peer that restarts must be reachable again. Each side keeps resending its
// signal for a while after connecting, so signals of the old run are still
// around when the new run starts: at once, or after resending has ended.
func TestNATManager_PeerRestart(t *testing.T) {
	for _, tc := range []struct {
		name string
		wait time.Duration
		left bool // the coordinator announced that B left
	}{
		{"while signals are still being resent", 1500 * time.Millisecond, false},
		{"after resending has ended", 11 * time.Second, false},
		{"after B left while signals are resent", 1500 * time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			idB := makeIdentity(t)
			a, b := newNATNode(t, makeIdentity(t)), newNATNode(t, idB)
			a.negotiate(t, b)
			b.negotiate(t, a)
			a.mustFind(t, "first run, A", b.port)
			b.mustFind(t, "first run, B", a.port)
			time.Sleep(tc.wait)

			b.dead.Store(true)
			b2 := newNATNode(t, idB) // same identity, new port
			if tc.left {
				a.mgr.PeerRemoved([32]byte(idB.Ed25519Public))
			}
			a.negotiate(t, b2)
			b2.negotiate(t, a)
			a.mustFind(t, "after restart, A", b2.port)
			b2.mustFind(t, "after restart, B", a.port)
		})
	}
}

// A repeat of the previous run's signal can still arrive once the next
// negotiation has begun. It must not be taken for the new run's signal.
func TestNATManager_LateRepeatIgnored(t *testing.T) {
	for _, tc := range []struct {
		name string
		left bool // the coordinator announced that B left
	}{{"B left and returned", true}, {"B registered again", false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			idB := makeIdentity(t)
			a, b := newNATNode(t, makeIdentity(t)), newNATNode(t, idB)
			a.negotiate(t, b)
			b.negotiate(t, a)
			a.mustFind(t, "first run, A", b.port)
			b.mustFind(t, "first run, B", a.port)
			old := *b.sent.Load()
			b.dead.Store(true)

			fromB := hex.EncodeToString(idB.Ed25519Public)
			if tc.left {
				a.mgr.PeerRemoved([32]byte(idB.Ed25519Public))
				a.mgr.DeliverSignal(fromB, old) // before the new negotiation
			}
			b2 := newNATNode(t, idB)
			a.negotiate(t, b2)
			a.mgr.DeliverSignal(fromB, old) // during it
			b2.negotiate(t, a)
			a.mustFind(t, "after restart, A", b2.port)
			b2.mustFind(t, "after restart, B", a.port)
		})
	}
}

// A peer that leaves during a negotiation must not block the next one, and
// must not be sent to the relay fallback.
func TestNATManager_PeerRemovedEndsSession(t *testing.T) {
	a := newNATNode(t, makeIdentity(t))
	var timeouts atomic.Int32
	a.mgr.OnPunchTimeout = func([32]byte) { timeouts.Add(1) }
	idB := makeIdentity(t)
	gone := newNATNode(t, idB)
	gone.dead.Store(true) // never answers
	a.negotiate(t, gone)

	a.mgr.PeerRemoved([32]byte(idB.Ed25519Public))
	b := newNATNode(t, idB)
	a.negotiate(t, b) // would be ignored if the old session still counted
	b.negotiate(t, a)
	a.mustFind(t, "A", b.port)
	b.mustFind(t, "B", a.port)
	if n := timeouts.Load(); n != 0 {
		t.Errorf("punch timeouts = %d, want 0", n)
	}
}
