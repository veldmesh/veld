// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/veldmesh/veld/internal/acl"
	"github.com/veldmesh/veld/internal/daemon/ipctypes"
	"github.com/veldmesh/veld/internal/peer"
)

// StatusResponse is returned by GET /api/status.
type StatusResponse struct {
	Running   bool         `json:"running"`
	VPNAddr   string       `json:"vpn_addr,omitempty"`
	PeerID    string       `json:"peer_id,omitempty"`
	NetworkID string       `json:"network_id,omitempty"`
	CoordAddr string       `json:"coord_addr,omitempty"`
	Peers     []PeerStatus `json:"peers"`
}

type PeerStatus struct {
	VPNAddr  string `json:"vpn_addr"`
	Endpoint string `json:"endpoint"`
	State    string `json:"state"`
}

// PolicyStatusProvider provides policy status for the IPC endpoint.
type PolicyStatusProvider interface {
	LocalPolicyStatus() ipctypes.LocalPolicyStatus
	NetworkPolicyStatus() ipctypes.NetworkPolicyStatus
	DropCounters() *acl.DropCounters
	RecentDrops() []ipctypes.DropEvent
}

// NetworkPolicyReloader provides network policy reload capability via IPC.
type NetworkPolicyReloader interface {
	ReloadNetworkPolicy() error
}

// NetworkPolicyPusher provides network policy push capability via IPC.
type NetworkPolicyPusher interface {
	PushNetworkPolicy(envelope []byte) (int, error)
}

// IPCServer is an HTTP server on a Unix domain socket that exposes daemon state.
type IPCServer struct {
	socketPath        string
	mu                sync.Mutex
	status            StatusResponse
	peerSource        func() []PeerStatus
	stopFn            func()
	srv               *http.Server
	listener          net.Listener
	policyProvider    PolicyStatusProvider
	netPolicyReloader NetworkPolicyReloader
	netPolicyPusher   NetworkPolicyPusher
	lastReloadTime    time.Time
}

// NewIPCServer creates an IPC server at the given socket path.
// stopFn is invoked when POST /api/shutdown is received.
// policyProvider provides policy status for /api/policy/status.
// netPolicyReloader provides network policy reload capability (can be nil).
// netPolicyPusher provides network policy push capability (can be nil).
func NewIPCServer(socketPath string, stopFn func(), policyProvider PolicyStatusProvider, netPolicyReloader NetworkPolicyReloader, netPolicyPusher NetworkPolicyPusher) *IPCServer {
	s := &IPCServer{
		socketPath:        socketPath,
		stopFn:            stopFn,
		policyProvider:    policyProvider,
		netPolicyReloader: netPolicyReloader,
		netPolicyPusher:   netPolicyPusher,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/shutdown", s.handleShutdown)
	mux.HandleFunc("/api/policy/status", s.handlePolicyStatus)
	mux.HandleFunc("/api/policy/reload-network", s.handleReloadNetworkPolicy)
	mux.HandleFunc("/api/policy/push", s.handlePolicyPush)
	s.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return s
}

// SetPolicyProvider sets the policy status provider.
// This should only be used if the provider wasn't available at construction time.
func (s *IPCServer) SetPolicyProvider(p PolicyStatusProvider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policyProvider = p
}

// SetNetworkPolicyReloader sets the network policy reloader.
func (s *IPCServer) SetNetworkPolicyReloader(r NetworkPolicyReloader) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.netPolicyReloader = r
}

// SetNetworkPolicyPusher sets the network policy pusher.
func (s *IPCServer) SetNetworkPolicyPusher(p NetworkPolicyPusher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.netPolicyPusher = p
}

// SetPeerSource makes GET /api/status list the peers as they are when it is
// asked. Peers join, connect and leave without UpdateStatus being called.
func (s *IPCServer) SetPeerSource(f func() []PeerStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerSource = f
}

// UpdateStatus atomically replaces the cached status.
func (s *IPCServer) UpdateStatus(st StatusResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = st
}

// Start begins listening. Returns an error if the socket cannot be created.
func (s *IPCServer) Start() error {
	dir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// The socket accepts shutdown requests and is trusted by `veld status`:
	// in a directory others can write to, another user could replace it
	// between the Remove and the Listen below.
	if fi, err := os.Stat(dir); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("socket directory %s is writable by other users; use a private directory for socket_path", dir)
	}
	os.Remove(s.socketPath) // remove stale socket
	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return err
	}
	// Owner and group only, whatever the umask.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(s.socketPath, 0o660); err != nil {
			_ = ln.Close()
			return err
		}
	}
	s.listener = ln
	go s.srv.Serve(ln)
	return nil
}

// Stop shuts down the IPC server and removes the socket file.
func (s *IPCServer) Stop() {
	s.srv.Shutdown(context.Background())
	if s.listener != nil {
		_ = s.listener.Close()
	}
	os.Remove(s.socketPath)
}

func (s *IPCServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	st := s.status
	peerSource := s.peerSource
	s.mu.Unlock()
	if peerSource != nil {
		st.Peers = peerSource()
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(st); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func (s *IPCServer) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusOK)
	go s.stopFn()
}

func (s *IPCServer) handlePolicyStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var resp ipctypes.PolicyStatusResponse
	s.mu.Lock()
	provider := s.policyProvider
	s.mu.Unlock()

	if provider != nil {
		resp.LocalPolicy = provider.LocalPolicyStatus()
		resp.NetworkPolicy = provider.NetworkPolicyStatus()
		resp.DropCounters = dropCountersToStatus(provider.DropCounters())
		resp.RecentDrops = provider.RecentDrops()
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func (s *IPCServer) handleReloadNetworkPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.Lock()
	reloader := s.netPolicyReloader
	now := time.Now()
	if now.Sub(s.lastReloadTime) < time.Second {
		s.mu.Unlock()
		http.Error(w, "rate limited: wait 1 second between reloads", http.StatusTooManyRequests)
		return
	}
	s.lastReloadTime = now
	s.mu.Unlock()

	if reloader == nil {
		http.Error(w, "network policy not configured", http.StatusNotFound)
		return
	}

	if err := reloader.ReloadNetworkPolicy(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func (s *IPCServer) handlePolicyPush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	s.mu.Lock()
	pusher := s.netPolicyPusher
	s.mu.Unlock()

	if pusher == nil {
		http.Error(w, "network policy push not available (no coordinator)", http.StatusNotFound)
		return
	}

	// Read the envelope from the request body
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10)) // 256 KiB max
	if err != nil {
		http.Error(w, "read request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(body) == 0 {
		http.Error(w, "empty policy envelope", http.StatusBadRequest)
		return
	}

	version, err := pusher.PushNetworkPolicy(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	resp := struct {
		Version int `json:"version"`
	}{Version: version}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

func dropCountersToStatus(dc *acl.DropCounters) ipctypes.DropCountersStatus {
	if dc == nil {
		return ipctypes.DropCountersStatus{
			ByPeer:         make(map[string]uint64),
			ByRule:         make(map[int]uint64),
			ByOutboundOnly: make(map[string]uint64),
		}
	}
	byPeer, byRule, byOO := dc.Snapshot()
	resp := ipctypes.DropCountersStatus{
		ByPeer:         make(map[string]uint64, len(byPeer)),
		ByRule:         make(map[int]uint64, len(byRule)),
		ByOutboundOnly: make(map[string]uint64, len(byOO)),
	}
	for k, v := range byPeer {
		resp.ByPeer[hex.EncodeToString(k[:])] = v
	}
	for k, v := range byRule {
		resp.ByRule[k] = v
	}
	for k, v := range byOO {
		resp.ByOutboundOnly[hex.EncodeToString(k[:])] = v
	}
	return resp
}

// peerTableSnapshot returns the current peer table as PeerStatus slice,
// ordered by VPN address.
func peerTableSnapshot(tbl *peer.Table) []PeerStatus {
	entries := tbl.List()
	slices.SortFunc(entries, func(a, b *peer.Entry) int { return a.VPNAddr.Compare(b.VPNAddr) })
	out := make([]PeerStatus, 0, len(entries))
	for _, e := range entries {
		ep := e.GetEndpoint()
		var epStr string
		if ep.IsValid() {
			epStr = ep.String()
		}
		state := "pending"
		switch e.GetState() {
		case peer.StateHandshaking:
			state = "handshaking"
		case peer.StateConnected:
			state = "connected"
		}
		out = append(out, PeerStatus{
			VPNAddr:  e.VPNAddr.String(),
			Endpoint: epStr,
			State:    state,
		})
	}
	return out
}
