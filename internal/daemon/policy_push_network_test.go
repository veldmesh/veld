// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package daemon

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/veldmesh/veld/internal/acl"
	"github.com/veldmesh/veld/internal/coord"
)

// A policy for another network must not reach the coordinator, which does not
// read it and would give it a version no node accepts.
func TestPushNetworkPolicy_OtherNetworkPushRefused(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	env, err := acl.SignPolicy("version = 1\nnetwork_id = \""+strings.Repeat("2", 32)+
		"\"\ndefault = \"deny\"\n[peers]\nx = \"ed25519:"+strings.Repeat("ab", 32)+"\"\n", key)
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{coordCli: &coord.Client{}}
	d.networkID = [16]byte{0x11}
	if _, err := d.PushNetworkPolicy(env); err == nil || !strings.Contains(err.Error(), "is for network") {
		t.Fatalf("err = %v, want a wrong-network refusal", err)
	}
}
