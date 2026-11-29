// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	intconfig "github.com/veldmesh/veld/internal/config"
	"github.com/veldmesh/veld/internal/peer"
)

// Peers join, connect and leave after the daemon has started. The status must
// show them as they are when it is asked for.
func TestStatus_PeersAreCurrent(t *testing.T) {
	cfg := &intconfig.Config{}
	cfg.Node.IdentityPath = filepath.Join(t.TempDir(), "id.json")
	cfg.Node.ListenAddr = "127.0.0.1:0"
	cfg.Node.NetworkID = strings.Repeat("a", 32)
	d, err := NewFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.conn.Close() })
	d.updateIPCStatus() // as at startup, before any peer is known

	status := func() []string {
		t.Helper()
		rec := httptest.NewRecorder()
		d.ipcSrv.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
		var st StatusResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if st.Peers == nil {
			t.Fatalf("peers is null in %s", rec.Body)
		}
		if !st.Running || st.NetworkID != cfg.Node.NetworkID {
			t.Fatalf("other status fields lost: %s", rec.Body)
		}
		out := []string{}
		for _, p := range st.Peers {
			out = append(out, p.VPNAddr+" "+p.State+" "+p.Endpoint)
		}
		return out
	}
	want := func(step string, lines ...string) {
		t.Helper()
		if got := status(); !slices.Equal(got, lines) {
			t.Errorf("%s: peers = %q, want %q", step, got, lines)
		}
	}
	want("no peers")

	// Added out of order: the listing is sorted by address, as numbers.
	var entries []*peer.Entry
	for i, addr := range []string{"10.0.0.10", "10.0.0.2", "10.0.0.9"} {
		e := &peer.Entry{ID: [32]byte{byte(i + 1)}, VPNAddr: netip.MustParseAddr(addr)}
		d.peerTbl.Upsert(e)
		entries = append(entries, e)
	}
	want("joined", "10.0.0.2 pending ", "10.0.0.9 pending ", "10.0.0.10 pending ")

	d.peerTbl.UpdateEndpoint(entries[1].ID, netip.MustParseAddrPort("192.0.2.1:51820"))
	entries[1].SetState(peer.StateConnected)
	want("connected", "10.0.0.2 connected 192.0.2.1:51820", "10.0.0.9 pending ", "10.0.0.10 pending ")

	d.peerTbl.Remove(entries[1].ID)
	want("left", "10.0.0.9 pending ", "10.0.0.10 pending ")
}
