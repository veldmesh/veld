// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"testing"
	"time"

	coordv1 "github.com/veldmesh/veld/gen/veld/coord/v1"
	"github.com/veldmesh/veld/internal/crypto"
)

// A peer that registers again without having left (it was killed) must not be
// given signals that were held for its previous run.
func TestServer_ReRegistrationDropsHeldSignals(t *testing.T) {
	srv, reg := testServer(t)
	defer reg.Close()
	ctx := context.Background()

	idA, idB := newRegisterIdentity(t), newRegisterIdentity(t)
	runs := int64(0)
	register := func(id *crypto.Identity, name string) string {
		t.Helper()
		req := newRegisterRequest(id, "test-net", "test-token", name, "", nil)
		// A peer's registrations must move forward in time, so sign with a
		// later second each run (signRegisterReq always uses the current one).
		runs++
		req.TimestampUnix = time.Now().Unix() + runs
		req.Signature = crypto.SignRegister(id.Ed25519Private, registerClaimsFor(req))
		resp, err := srv.Register(ctx, req)
		if err != nil {
			t.Fatalf("Register %s: %v", name, err)
		}
		return resp.PeerId
	}
	a, b := register(idA, "node-a"), register(idB, "node-b")
	signal := func(payload string) {
		t.Helper()
		if _, err := srv.SendSignal(ctx, signSendSignal(t, idB, &coordv1.SendSignalRequest{
			Token: "test-token", FromPeerId: b, ToPeerId: a, Payload: []byte(payload),
		})); err != nil {
			t.Fatalf("SendSignal: %v", err)
		}
	}

	signal("for the old run")
	register(idA, "node-a")
	signal("for the new run")

	stream := newFakeWatchStream()
	done := make(chan error, 1)
	go func() {
		done <- srv.Watch(signWatch(t, idA, &coordv1.WatchRequest{NetworkId: "test-net", Token: "test-token", PeerId: a}), stream)
	}()
	time.Sleep(100 * time.Millisecond)
	stream.cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Watch goroutine did not finish")
	}

	var got []string
	for _, ev := range stream.events {
		if ev.Type == coordv1.EventType_SIGNAL {
			got = append(got, string(ev.Signal.Payload))
		}
	}
	if len(got) != 1 || got[0] != "for the new run" {
		t.Fatalf("delivered signals = %q, want only the one for the new run", got)
	}
}
