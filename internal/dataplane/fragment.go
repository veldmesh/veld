// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package dataplane

import (
	"sync"
	"time"

	"github.com/veldmesh/veld/internal/acl"
)

const (
	// fragmentTTL matches how long Linux waits for the rest of a datagram.
	fragmentTTL  = 30 * time.Second
	maxFragments = 4096
)

// fragmentKey identifies one fragmented datagram on its way between two nodes.
type fragmentKey struct {
	from, to     [32]byte
	srcIP, dstIP [16]byte
	proto        acl.Proto
	ipv6         bool
	id           uint32
}

// fragmentGrant is what the first fragment of a datagram was allowed as.
type fragmentGrant struct {
	permit    permit
	headerEnd int
	expires   time.Time
}

// fragmentTable remembers the datagrams whose first fragment passed the policy.
// Only that fragment has ports, so the later ones are judged by it. One that
// arrives before it is dropped.
type fragmentTable struct {
	mu     sync.Mutex
	grants map[fragmentKey]fragmentGrant
}

func (t *fragmentTable) set(k fragmentKey, g fragmentGrant) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.grants == nil {
		t.grants = make(map[fragmentKey]fragmentGrant)
	}
	if _, ok := t.grants[k]; !ok && len(t.grants) >= maxFragments {
		now := time.Now()
		for old, have := range t.grants {
			if now.After(have.expires) {
				delete(t.grants, old)
			}
		}
		for old := range t.grants {
			if len(t.grants) < maxFragments {
				break
			}
			delete(t.grants, old)
		}
	}
	t.grants[k] = g
}

func (t *fragmentTable) get(k fragmentKey) (fragmentGrant, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	g, ok := t.grants[k]
	if ok && time.Now().After(g.expires) {
		delete(t.grants, k)
		return fragmentGrant{}, false
	}
	return g, ok
}

func (t *fragmentTable) delete(k fragmentKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.grants, k)
}

// filterPacket applies the policy to one packet, fragmented or not.
func (d *Dispatcher) filterPacket(pd acl.PolicyDecider, pkt []byte, flow acl.Flow, kind acl.Kind, from, to [32]byte) (bool, acl.Decision, uint16) {
	frag, fragmented := acl.ParseFragment(pkt)
	if !fragmented {
		allowed, dec, p := d.filter(pd, flow, kind, from, to)
		return allowed, dec, p.port
	}
	key := fragmentKey{from: from, to: to, srcIP: flow.SrcIP, dstIP: flow.DstIP, proto: flow.Proto, ipv6: flow.IPv6, id: frag.ID}

	if frag.Offset == 0 {
		allowed, dec, p := d.filter(pd, flow, kind, from, to)
		if allowed && frag.HeaderEnd > 0 {
			d.fragments.set(key, fragmentGrant{permit: p, headerEnd: frag.HeaderEnd, expires: time.Now().Add(fragmentTTL)})
		} else {
			d.fragments.delete(key)
		}
		return allowed, dec, p.port
	}

	if !enforcing(pd) {
		return true, acl.Decision{Action: acl.ActionAllow, RuleIndex: -1}, 0
	}
	// A later fragment that overlaps the checked header could rewrite it
	// when the receiver reassembles the datagram.
	g, ok := d.fragments.get(key)
	if !ok || frag.Offset < g.headerEnd {
		return false, acl.Decision{Action: acl.ActionDeny, RuleIndex: -1}, 0
	}
	// Checked again so a policy change applies at once.
	dec := pd.Decide(g.permit.initiator, g.permit.responder, flow.Proto, g.permit.port)
	return dec.Action != acl.ActionDeny, dec, g.permit.port
}
