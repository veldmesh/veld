// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	coordcore "github.com/veldmesh/veld/coord/core"
	coordserver "github.com/veldmesh/veld/coord/server"
)

func TestPinAdminKeys(t *testing.T) {
	reg, err := coordserver.NewRegistry(filepath.Join(t.TempDir(), "coord.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reg.Close() })
	network := coordcore.Network{ID: "net", CIDR: netip.MustParsePrefix("10.100.0.0/24"), Name: "n"}
	if err := reg.CreateNetwork(network, "account-1"); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var want [32]byte
	copy(want[:], pub)

	// Both spellings the daemon config accepts.
	for _, spelled := range []string{base64.StdEncoding.EncodeToString(pub), hex.EncodeToString(pub)} {
		if err := pinAdminKeys(reg, "net", "account-1", []string{"ed25519:" + spelled}); err != nil {
			t.Fatalf("pin %s: %v", spelled, err)
		}
		keys, err := reg.GetNetworkAdminKeys("net")
		if _, ok := keys[want]; err != nil || !ok || len(keys) != 1 {
			t.Fatalf("stored keys = %v, err %v", keys, err)
		}
	}
	for _, bad := range []string{"", "ed25519:short", base64.StdEncoding.EncodeToString(pub)} {
		if err := pinAdminKeys(reg, "net", "account-1", []string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if keys, _ := reg.GetNetworkAdminKeys("net"); len(keys) != 1 {
		t.Errorf("a rejected key changed the stored keys: %v", keys)
	}
}

// hangingServer behaves like gRPC with an open Watch stream: GracefulStop
// returns only once Stop has closed the connections.
type hangingServer struct{ stopped chan struct{} }

func (s hangingServer) GracefulStop() { <-s.stopped }
func (s hangingServer) Stop()         { close(s.stopped) }

func TestStopGRPC_DoesNotHangOnOpenStreams(t *testing.T) {
	done := make(chan struct{})
	go func() {
		stopGRPC(hangingServer{make(chan struct{})}, 10*time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown hung")
	}
}
