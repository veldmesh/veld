// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package dataplane

import (
	"encoding/binary"
	"testing"
	"time"
)

// ipFrag builds one IPv4 fragment: data is the part of the IP payload that
// starts at byte offset.
func ipFrag(src, dst [4]byte, proto byte, id uint16, offset int, more bool, data []byte) []byte {
	p := make([]byte, 20+len(data))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:6], id)
	ff := uint16(offset / 8)
	if more {
		ff |= 0x2000
	}
	binary.BigEndian.PutUint16(p[6:8], ff)
	p[8], p[9] = 64, proto
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	copy(p[20:], data)
	return p
}

// udpFrags is a 3-part datagram of 4008 bytes (UDP header included).
func udpFrags(src, dst [4]byte, sport, dport, id uint16) [3][]byte {
	body := make([]byte, 4008)
	binary.BigEndian.PutUint16(body[0:2], sport)
	binary.BigEndian.PutUint16(body[2:4], dport)
	binary.BigEndian.PutUint16(body[4:6], uint16(len(body)))
	return [3][]byte{
		ipFrag(src, dst, 17, id, 0, true, body[:1400]),
		ipFrag(src, dst, 17, id, 1400, true, body[1400:2800]),
		ipFrag(src, dst, 17, id, 2800, false, body[2800:]),
	}
}

func (h *connHarness) wantAll(what string, pass func([]byte) bool, f [3][]byte, want bool) {
	h.t.Helper()
	for i, p := range f {
		if got := pass(p); got != want {
			h.t.Errorf("%s, fragment %d: passed=%v, want %v", what, i, got, want)
		}
	}
}

const allPorts = "[[rule]]\nfrom = \"b\"\nto = \"self\"\nports = [\"*\"]\n[[rule]]\nfrom = \"self\"\nto = \"b\"\nports = [\"*\"]\n"

func TestDispatcher_Fragments_AllowedDatagramsPass(t *testing.T) {
	for name, rules := range map[string]string{"port rule": outboundRules, "all ports": allPorts} {
		h := newConnHarness(t, rules)
		h.wantAll(name+": our large query", h.sent, udpFrags(selfIP, peerIP, 40000, 53, 1), true)
		h.wantAll(name+": peer large answer", h.delivered, udpFrags(peerIP, selfIP, 53, 40000, 2), true)
	}
	h := newConnHarness(t, inboundRules)
	h.wantAll("peer large query", h.delivered, udpFrags(peerIP, selfIP, 40000, 53, 3), true)
	h.wantAll("our large answer", h.sent, udpFrags(selfIP, peerIP, 53, 40000, 4), true)
}

func TestDispatcher_Fragments_DeniedDatagramsStayBlocked(t *testing.T) {
	h := newConnHarness(t, inboundRules)
	h.wantAll("peer to a closed port", h.delivered, udpFrags(peerIP, selfIP, 40000, 54, 1), false)
	h.wantAll("our own large query", h.sent, udpFrags(selfIP, peerIP, 5000, 53, 2), false)

	f := udpFrags(peerIP, selfIP, 40000, 53, 3)
	h.want("tail before its head", h.delivered(f[1]), false)
	h.want("head", h.delivered(f[0]), true)
	tail := make([]byte, 64)
	h.want("another ID", h.delivered(ipFrag(peerIP, selfIP, 17, 9, 1400, false, tail)), false)
	h.want("another protocol", h.delivered(ipFrag(peerIP, selfIP, 6, 3, 1400, false, tail)), false)
	h.want("other direction", h.sent(ipFrag(selfIP, peerIP, 17, 3, 1400, false, tail)), false)

	// A denied head with the same ID ends the earlier permission.
	h.want("denied head", h.delivered(udpFrags(peerIP, selfIP, 40000, 54, 3)[0]), false)
	h.want("tail after denied head", h.delivered(f[2]), false)
}

// A later fragment must never be able to rewrite the header that was checked.
func TestDispatcher_Fragments_CannotRewriteTheCheckedHeader(t *testing.T) {
	h := newConnHarness(t, inboundRules)
	syn := tcpPacket(peerIP, selfIP, 40000, 22, fSYN)[20:]
	head := ipFrag(peerIP, selfIP, 6, 7, 0, true, append(append([]byte{}, syn...), make([]byte, 4)...))
	h.want("TCP head", h.delivered(head), true)
	h.want("fragment over the TCP header", h.delivered(ipFrag(peerIP, selfIP, 6, 7, 8, true, make([]byte, 16))), false)
	h.want("fragment after the TCP header", h.delivered(ipFrag(peerIP, selfIP, 6, 7, 24, false, make([]byte, 16))), true)

	// The IP length covers 8 bytes only; what follows is padding the
	// receiving system discards, so it can't vouch for later fragments.
	short := ipFrag(peerIP, selfIP, 6, 8, 0, true, syn)
	binary.BigEndian.PutUint16(short[2:4], 28)
	h.delivered(short)
	h.want("tail of a truncated head", h.delivered(ipFrag(peerIP, selfIP, 6, 8, 24, false, make([]byte, 16))), false)
}

func TestDispatcher_Fragments_PolicyChangeAppliesToTails(t *testing.T) {
	h := newConnHarness(t, inboundRules)
	f := udpFrags(peerIP, selfIP, 40000, 53, 1)
	h.want("head", h.delivered(f[0]), true)
	h.setPolicy("")
	h.want("tail after revoke", h.delivered(f[1]), false)
}

func TestDispatcher_Fragments_NoPolicyPassesEverything(t *testing.T) {
	h := newConnHarness(t, "")
	f := udpFrags(peerIP, selfIP, 40000, 53, 1)
	h.want("tail first, inbound", h.delivered(f[1]), true)
	h.want("tail first, outbound", h.sent(udpFrags(selfIP, peerIP, 53, 40000, 2)[1]), true)
}

func TestFragmentTable_ExpiryAndLimit(t *testing.T) {
	var table fragmentTable
	table.set(fragmentKey{id: 1}, fragmentGrant{expires: time.Now().Add(-time.Second)})
	if _, ok := table.get(fragmentKey{id: 1}); ok {
		t.Error("an expired grant is still used")
	}
	for i := range maxFragments + 100 {
		table.set(fragmentKey{id: uint32(i)}, fragmentGrant{expires: time.Now().Add(time.Minute)})
	}
	if len(table.grants) > maxFragments {
		t.Errorf("table holds %d grants, limit %d", len(table.grants), maxFragments)
	}
	if _, ok := table.get(fragmentKey{id: maxFragments + 99}); !ok {
		t.Error("the newest grant was not kept")
	}
}
