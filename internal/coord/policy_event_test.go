// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package coord

import (
	"testing"

	coordv1 "github.com/veldmesh/veld/gen/veld/coord/v1"
)

// A policy event names no peer. It must still reach the daemon.
func TestHandleEvent_NetworkPolicyWithoutPeer(t *testing.T) {
	var got []byte
	c := &Client{OnNetworkPolicy: func(e []byte) { got = e }}
	c.handleEvent(&coordv1.PeerEvent{
		Type:          coordv1.EventType_NETWORK_POLICY,
		NetworkPolicy: &coordv1.NetworkPolicyEvent{Envelope: []byte("envelope")},
	}, "self")
	if string(got) != "envelope" {
		t.Fatalf("OnNetworkPolicy got %q", got)
	}
}
