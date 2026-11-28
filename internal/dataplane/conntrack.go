// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package dataplane

import "github.com/veldmesh/veld/internal/acl"

// enforcer is implemented by deciders that can tell when no policy is loaded.
// A decider without it is always enforcing.
type enforcer interface{ Enforcing() bool }

func enforcing(pd acl.PolicyDecider) bool {
	e, ok := pd.(enforcer)
	return !ok || e.Enforcing()
}

// filter decides whether a packet travelling from one node to the other may
// pass, and keeps the flow table up to date. It returns the decision and the
// destination port it was made for, for drop reporting.
//
// A policy rule allows one side to start a connection. So a packet of a tracked
// connection, in either direction, is checked as that connection: from its
// initiator to the responder on the service port. The check runs per packet,
// so a policy change applies to open connections at once.
func (d *Dispatcher) filter(pd acl.PolicyDecider, flow acl.Flow, kind acl.Kind, from, to [32]byte) (bool, acl.Decision, uint16) {
	tracked, ok := d.flowTable.Get(flow)
	ok = ok && (tracked.State == acl.FlowStateEstablished || tracked.State == acl.FlowStateClosing) &&
		(tracked.InitiatorPeerID == from || tracked.InitiatorPeerID == to)

	// A TCP SYN or an echo request opens a new connection even when its
	// addresses and ports are already tracked. UDP has no such marker (every
	// datagram parses as a start), so a tracked UDP flow is tried first.
	if ok && (kind != acl.KindStart || flow.Proto == acl.ProtoUDP) {
		initiator, responder := tracked.InitiatorPeerID, to
		if initiator == to {
			responder = from
		}
		dec := pd.Decide(initiator, responder, flow.Proto, tracked.InitiatorServicePort)
		if dec.Action != acl.ActionDeny {
			if kind == acl.KindEnd {
				// Still checked per packet: the other side keeps sending
				// until the connection is fully closed.
				d.flowTable.UpdateState(flow, acl.FlowStateClosing)
			}
			return true, dec, tracked.InitiatorServicePort
		}
		if kind != acl.KindStart {
			d.flowTable.UpdateState(flow, acl.FlowStateClosing)
			return false, dec, tracked.InitiatorServicePort
		}
		// A datagram the old flow no longer permits may be allowed as a new
		// one started by this sender.
	}

	// Only a connection start is accepted from the peer without a tracked
	// flow. Our own packets are checked on their own addresses and ports.
	inbound := to == d.selfPeerID
	if kind != acl.KindStart && inbound {
		if !enforcing(pd) {
			return true, acl.Decision{Action: acl.ActionAllow, RuleIndex: -1}, flow.DstPort
		}
		return false, acl.Decision{Action: acl.ActionDeny, RuleIndex: -1}, flow.DstPort
	}
	dec := pd.Decide(from, to, flow.Proto, flow.DstPort)
	if dec.Action == acl.ActionDeny {
		return false, dec, flow.DstPort
	}
	if kind == acl.KindStart {
		d.flowTable.Open(flow, from, flow.DstPort)
	}
	return true, dec, flow.DstPort
}
