// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package dataplane

import (
	"encoding/hex"
	"net"
	"net/netip"
	"testing"

	"github.com/veldmesh/veld/internal/acl"
	"github.com/veldmesh/veld/internal/peer"
	"github.com/veldmesh/veld/internal/session"
	"github.com/veldmesh/veld/internal/tun"
)

// recordingTUN counts packets handed to the local network stack.
type recordingTUN struct {
	tun.TUN
	writes int
}

func (r *recordingTUN) Write(p []byte) (int, error) { r.writes++; return len(p), nil }

// connHarness drives both packet paths of one dispatcher synchronously, so a
// whole connection can be replayed packet by packet.
type connHarness struct {
	t    *testing.T
	d    *Dispatcher
	conn *fakeConn
	tun  *recordingTUN
	peer *session.Session
}

var (
	selfIP = [4]byte{10, 0, 0, 1}
	peerIP = [4]byte{10, 0, 0, 2}
)

// newConnHarness builds a default-deny node "self" with one peer "b". rules is
// the TOML that follows the peer table; empty rules means no policy at all.
func newConnHarness(t *testing.T, rules string) *connHarness {
	t.Helper()
	sessSelf, sessPeer := newTestSessionPair(t)
	var selfID, peerID [32]byte
	selfID[0], peerID[0] = 0x01, 0x02
	entry := &peer.Entry{ID: peerID, VPNAddr: mustAddr("10.0.0.2")}
	entry.SetEndpoint(mustAddrPort("1.2.3.4:5000"))
	entry.SetSession(sessSelf)
	peers := peer.New()
	peers.Upsert(entry)

	conn := newFakeConn()
	rec := &recordingTUN{TUN: tun.NewMemTUN("tun0", netip.MustParsePrefix("10.0.0.1/24"), 1420)}
	d := New(rec, conn, peers)
	d.SetSelfPeerID(selfID)
	h := &connHarness{t: t, d: d, conn: conn, tun: rec, peer: sessPeer}
	if rules != "" {
		h.setPolicy(rules)
	}
	return h
}

func (h *connHarness) setPolicy(rules string) {
	h.t.Helper()
	var selfID, peerID [32]byte
	selfID[0], peerID[0] = 0x01, 0x02
	p, _, err := acl.ParsePolicy("version = 1\ndefault = \"deny\"\n[peers]\nself = \"ed25519:" +
		hex.EncodeToString(selfID[:]) + "\"\nb = \"ed25519:" + hex.EncodeToString(peerID[:]) + "\"\n" + rules)
	if err != nil {
		h.t.Fatalf("ParsePolicy: %v", err)
	}
	h.d.SetPolicyDecider(p.Compile())
}

// sent reports whether a packet from the local stack leaves for the peer.
func (h *connHarness) sent(pkt []byte) bool {
	h.d.handleTunPacket(pkt)
	select {
	case <-h.conn.out:
		return true
	default:
		return false
	}
}

// delivered reports whether a packet from the peer reaches the local stack.
func (h *connHarness) delivered(pkt []byte) bool {
	h.t.Helper()
	nonce, ct, err := h.peer.Encrypt(pkt)
	if err != nil {
		h.t.Fatalf("encrypt: %v", err)
	}
	before := h.tun.writes
	h.d.handleUDPPacket(buildDataPacket(nonce, ct), &net.UDPAddr{IP: net.ParseIP("1.2.3.4"), Port: 5000})
	return h.tun.writes > before
}

func (h *connHarness) want(what string, got, want bool) {
	h.t.Helper()
	if got != want {
		h.t.Errorf("%s: passed=%v, want %v", what, got, want)
	}
}

func tcpPacket(src, dst [4]byte, sport, dport uint16, flags byte) []byte {
	p := buildTCPSYNPacket(src, dst, sport, dport)
	p[33] = flags
	return p
}

const (
	fSYN    = 0x02
	fSYNACK = 0x12
	fACK    = 0x10
	fFINACK = 0x11
)

func icmpEcho(src, dst [4]byte, typ byte) []byte {
	body := []byte{typ, 0, 0, 0, 0, 1, 0, 1}
	p := buildIPv4Packet(src, dst, body)
	copy(p[20:], body)
	p[9] = 1
	return p
}

const inboundRules = "[[rule]]\nfrom = \"b\"\nto = \"self\"\nports = [\"tcp/22\", \"udp/53\", \"icmp\"]\n"
const outboundRules = "[[rule]]\nfrom = \"self\"\nto = \"b\"\nports = [\"tcp/22\", \"udp/53\", \"icmp\"]\n"

// The peer connects to us: our replies must leave, through connection close.
func TestDispatcher_Conn_RepliesToAllowedInboundTCP(t *testing.T) {
	h := newConnHarness(t, inboundRules)
	h.want("peer SYN", h.delivered(tcpPacket(peerIP, selfIP, 40000, 22, fSYN)), true)
	h.want("our SYN-ACK", h.sent(tcpPacket(selfIP, peerIP, 22, 40000, fSYNACK)), true)
	h.want("peer ACK", h.delivered(tcpPacket(peerIP, selfIP, 40000, 22, fACK)), true)
	h.want("our data", h.sent(tcpPacket(selfIP, peerIP, 22, 40000, fACK)), true)
	h.want("peer FIN (half-close)", h.delivered(tcpPacket(peerIP, selfIP, 40000, 22, fFINACK)), true)
	h.want("our data after their FIN", h.sent(tcpPacket(selfIP, peerIP, 22, 40000, fACK)), true)
	h.want("peer ACK after their FIN", h.delivered(tcpPacket(peerIP, selfIP, 40000, 22, fACK)), true)
	h.want("our FIN", h.sent(tcpPacket(selfIP, peerIP, 22, 40000, fFINACK)), true)
	h.want("peer last ACK", h.delivered(tcpPacket(peerIP, selfIP, 40000, 22, fACK)), true)
	// Allowing their connection does not let us start one to them.
	h.want("our new SYN", h.sent(tcpPacket(selfIP, peerIP, 41000, 22, fSYN)), false)
	h.want("our SYN reusing their ports", h.sent(tcpPacket(selfIP, peerIP, 22, 40000, fSYN)), false)
}

// We connect out and the peer closes first: nothing after its FIN may be lost.
func TestDispatcher_Conn_OutboundTCPPeerClosesFirst(t *testing.T) {
	h := newConnHarness(t, outboundRules)
	h.want("our SYN", h.sent(tcpPacket(selfIP, peerIP, 40000, 22, fSYN)), true)
	h.want("peer SYN-ACK", h.delivered(tcpPacket(peerIP, selfIP, 22, 40000, fSYNACK)), true)
	h.want("peer FIN", h.delivered(tcpPacket(peerIP, selfIP, 22, 40000, fFINACK)), true)
	h.want("our ACK", h.sent(tcpPacket(selfIP, peerIP, 40000, 22, fACK)), true)
	h.want("our FIN", h.sent(tcpPacket(selfIP, peerIP, 40000, 22, fFINACK)), true)
	h.want("peer last ACK", h.delivered(tcpPacket(peerIP, selfIP, 22, 40000, fACK)), true)
	h.want("peer new SYN", h.delivered(tcpPacket(peerIP, selfIP, 50000, 22, fSYN)), false)
}

func TestDispatcher_Conn_UDPAndPingReplies(t *testing.T) {
	udp := func(src, dst [4]byte, sport, dport uint16) []byte {
		return buildUDPv4Packet(src, dst, sport, dport, []byte("x"))
	}
	t.Run("peer asks", func(t *testing.T) {
		h := newConnHarness(t, inboundRules)
		h.want("peer query", h.delivered(udp(peerIP, selfIP, 40000, 53)), true)
		h.want("our answer", h.sent(udp(selfIP, peerIP, 53, 40000)), true)
		h.want("peer second query", h.delivered(udp(peerIP, selfIP, 40000, 53)), true)
		h.want("our unrelated datagram", h.sent(udp(selfIP, peerIP, 5000, 53)), false)
		h.want("peer ping", h.delivered(icmpEcho(peerIP, selfIP, 8)), true)
		h.want("our pong", h.sent(icmpEcho(selfIP, peerIP, 0)), true)
		h.want("our own ping", h.sent(icmpEcho(selfIP, peerIP, 8)), false)
	})
	t.Run("we ask", func(t *testing.T) {
		h := newConnHarness(t, outboundRules)
		h.want("our query", h.sent(udp(selfIP, peerIP, 40000, 53)), true)
		h.want("peer answer", h.delivered(udp(peerIP, selfIP, 53, 40000)), true)
		h.want("peer unrelated datagram", h.delivered(udp(peerIP, selfIP, 5000, 53)), false)
		h.want("our ping", h.sent(icmpEcho(selfIP, peerIP, 8)), true)
		h.want("peer pong", h.delivered(icmpEcho(peerIP, selfIP, 0)), true)
		h.want("peer own ping", h.delivered(icmpEcho(peerIP, selfIP, 8)), false)
	})
}

// A policy change must cut an open connection in both directions, including
// FIN segments, which can carry data.
func TestDispatcher_Conn_RevocationCutsBothDirections(t *testing.T) {
	h := newConnHarness(t, inboundRules)
	h.delivered(tcpPacket(peerIP, selfIP, 40000, 22, fSYN))
	h.want("our SYN-ACK", h.sent(tcpPacket(selfIP, peerIP, 22, 40000, fSYNACK)), true)
	h.setPolicy("")
	h.want("peer FIN after revoke", h.delivered(tcpPacket(peerIP, selfIP, 40000, 22, fFINACK)), false)
	h.want("peer ACK after revoke", h.delivered(tcpPacket(peerIP, selfIP, 40000, 22, fACK)), false)
	h.want("our data after revoke", h.sent(tcpPacket(selfIP, peerIP, 22, 40000, fACK)), false)
}

// Without any policy nothing is filtered, even for a connection the flow table
// does not know: it expired while idle, or the daemon restarted.
func TestDispatcher_Conn_NoPolicyPassesUnknownConnections(t *testing.T) {
	h := newConnHarness(t, "")
	h.d.SetPolicyDecider(acl.NewLocalPolicyLoader("", [32]byte{}, nil, &acl.PolicySwap{}, &acl.PolicySwap{}).CombinedPolicy())
	h.want("peer data", h.delivered(tcpPacket(peerIP, selfIP, 40000, 22, fACK)), true)
	h.want("peer FIN", h.delivered(tcpPacket(peerIP, selfIP, 40001, 22, fFINACK)), true)
	h.want("our data", h.sent(tcpPacket(selfIP, peerIP, 22, 40000, fACK)), true)
}
