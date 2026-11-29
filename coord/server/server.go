// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	coordcore "github.com/veldmesh/veld/coord/core"
	coordv1 "github.com/veldmesh/veld/gen/veld/coord/v1"
	"github.com/veldmesh/veld/internal/acl"
	"github.com/veldmesh/veld/internal/crypto"
)

// watchLastSeenRefresh is how often an active Watch stream refreshes the
// peer's LastSeen in the registry, so a long-lived connected daemon is never
// considered stale by the TTL sweep.
const watchLastSeenRefresh = time.Minute

// errRegisterAuth is the single error returned to clients for any Register
// signature or timestamp verification failure. It leaks no detail about
// which check failed or the server's clock.
const errRegisterAuth = "invalid register signature or timestamp"

// Server implements coordv1.CoordServer.
type Server struct {
	coordv1.UnimplementedCoordServer
	registry *Registry
	bus      *Bus
	enforcer coordcore.PlanEnforcer
	accounts coordcore.AccountStore
	audit    coordcore.AuditLogger
	subnet   coordcore.SubnetPolicy
	hooks    coordcore.LifecycleHooks

	// connected tracks peers with an active Watch stream (peer ID → open
	// stream count). The TTL sweep never removes a connected peer.
	connectedMu sync.Mutex
	connected   map[string]int

	// seen rejects replays of Register and call signatures.
	seen *seenSignatures
}

// New wires all components together. The registry must already be opened.
func New(
	registry *Registry,
	bus *Bus,
	enforcer coordcore.PlanEnforcer,
	accounts coordcore.AccountStore,
	audit coordcore.AuditLogger,
	subnet coordcore.SubnetPolicy,
	hooks coordcore.LifecycleHooks,
) *Server {
	return &Server{
		registry:  registry,
		bus:       bus,
		enforcer:  enforcer,
		accounts:  accounts,
		audit:     audit,
		subnet:    subnet,
		hooks:     hooks,
		connected: make(map[string]int),
		seen:      newSeenSignatures(crypto.CallTimestampWindow * time.Second),
	}
}

// validPeerName reports whether name is empty or a DNS label.
func validPeerName(name string) bool {
	if name == "" {
		return true
	}
	if len(name) > 63 || name[0] == '-' || name[len(name)-1] == '-' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// errCallAuth is returned for every failed call signature check.
const errCallAuth = "call signature verification failed"

// verifyCall checks that sig is a fresh, unused call signature over claims by
// rec's Ed25519 key.
func (s *Server) verifyCall(rec peerRecord, sig []byte, claims crypto.CallClaims) error {
	pub, err := base64.StdEncoding.DecodeString(rec.Ed25519Public)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return status.Error(codes.Unauthenticated, errCallAuth)
	}
	now := time.Now()
	if err := crypto.VerifyCallSignature(ed25519.PublicKey(pub), sig, claims, now.Unix()); err != nil {
		log.Printf("%s verification failed: %v (check system clock if timestamp error)", claims.Method, err)
		return status.Error(codes.Unauthenticated, errCallAuth)
	}
	if !s.seen.firstUse(sig, now) {
		return status.Error(codes.Unauthenticated, errCallAuth)
	}
	return nil
}

// errNetworkNotFound and errPeerNotFound are the errors every per-account
// authorization check fails with: codes.NotFound, the same error a
// nonexistent network or peer produces, so a caller cannot tell "owned by
// another account" apart from "does not exist".
var (
	errNetworkNotFound = status.Error(codes.NotFound, "network not found")
	errPeerNotFound    = status.Error(codes.NotFound, "peer not found")
)

// authorizeNetwork returns nil when networkID names an existing network
// owned by accountID. It is the single per-account gate every RPC that
// names a network must pass, so a request can only read or change state
// inside networks owned by the token's account.
func (s *Server) authorizeNetwork(networkID, accountID string) error {
	_, owner, err := s.registry.GetNetwork(networkID)
	if err != nil || owner != accountID {
		return errNetworkNotFound
	}
	return nil
}

// authorizePeer returns the record of peerID when that peer is registered
// in a network owned by accountID — and, when networkID is non-empty, in
// that network in particular. It is the single per-account gate every RPC
// that names a peer must pass, so a request can only name peers registered
// in networks owned by the token's account.
func (s *Server) authorizePeer(peerID, networkID, accountID string) (peerRecord, error) {
	rec, err := s.registry.GetPeer(peerID)
	if err != nil {
		return peerRecord{}, errPeerNotFound
	}
	if networkID != "" && rec.NetworkID != networkID {
		return peerRecord{}, errPeerNotFound
	}
	if err := s.authorizeNetwork(rec.NetworkID, accountID); err != nil {
		return peerRecord{}, errPeerNotFound
	}
	return rec, nil
}

// markConnected records an active Watch stream for peerID.
func (s *Server) markConnected(peerID string) {
	s.connectedMu.Lock()
	defer s.connectedMu.Unlock()
	s.connected[peerID]++
}

// markDisconnected records the end of a Watch stream for peerID.
func (s *Server) markDisconnected(peerID string) {
	s.connectedMu.Lock()
	defer s.connectedMu.Unlock()
	if n := s.connected[peerID]; n <= 1 {
		delete(s.connected, peerID)
	} else {
		s.connected[peerID] = n - 1
	}
}

// IsConnected reports whether peerID currently has an active Watch stream.
func (s *Server) IsConnected(peerID string) bool {
	s.connectedMu.Lock()
	defer s.connectedMu.Unlock()
	return s.connected[peerID] > 0
}

// keepLastSeenFresh touches the peer's LastSeen now and every
// watchLastSeenRefresh until ctx is done, so a connected daemon is never
// swept as stale even if it stays online longer than the peer TTL.
func (s *Server) keepLastSeenFresh(ctx context.Context, peerID string) {
	go func() {
		_ = s.registry.TouchPeer(peerID)
		ticker := time.NewTicker(watchLastSeenRefresh)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = s.registry.TouchPeer(peerID)
			}
		}
	}()
}

// ExpelStalePeers removes peers whose registration lapsed beyond ttl and
// applies the same side effects as a graceful Leave: lifecycle hooks, an
// audit entry, and a LEAVE event to the network's watchers. Peers with an
// active Watch stream are skipped. Implements Sweeper.
func (s *Server) ExpelStalePeers(ctx context.Context, ttl time.Duration) (int, error) {
	removed, err := s.registry.SweepStalePeers(ttl, s.IsConnected)
	if err != nil {
		return 0, err
	}
	for _, rec := range removed {
		vpnAddr, _ := netip.ParseAddr(rec.VPNAddr)
		net, accountID, _ := s.registry.GetNetwork(rec.NetworkID)
		peer := coordcore.Peer{ID: rec.ID, Name: rec.Name, VPNAddr: vpnAddr, NetworkID: rec.NetworkID}
		s.hooks.OnPeerLeft(ctx, peer, net)

		_ = s.audit.Log(ctx, coordcore.AuditEvent{
			Kind:      coordcore.AuditPeerLeft,
			AccountID: accountID,
			NetworkID: rec.NetworkID,
			PeerID:    rec.ID,
			Detail:    "registration expired (TTL sweep)",
			At:        time.Now(),
		})

		s.bus.DropPendingSignals(rec.ID)
		s.bus.Publish(rec.NetworkID, &coordv1.PeerEvent{
			Type: coordv1.EventType_LEAVE,
			Peer: &coordv1.Peer{Id: rec.ID, Name: rec.Name},
		})
	}
	return len(removed), nil
}

// Register assigns a VPN IP and records the peer.
func (s *Server) Register(ctx context.Context, req *coordv1.RegisterRequest) (*coordv1.RegisterResponse, error) {
	// Resolve token → account
	acc, err := s.accounts.Resolve(ctx, req.Token)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "invalid token")
	}

	if err := s.authorizeNetwork(req.NetworkId, acc.ID); err != nil {
		return nil, err
	}

	// Ask the enforcer for the limit (-1 = unlimited) so we can enforce it
	// atomically inside the registry write transaction.
	machineLimit := s.enforcer.MachineLimitFor(ctx, req.NetworkId)

	// Decode base64 Ed25519 public key → use as peer ID (hex)
	ed25519Bytes, err := base64.StdEncoding.DecodeString(req.Ed25519Public)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid ed25519_public")
	}
	if len(ed25519Bytes) != ed25519.PublicKeySize {
		return nil, status.Errorf(codes.InvalidArgument, "invalid ed25519_public")
	}
	peerID := hex.EncodeToString(ed25519Bytes)

	// Proof of key possession: only the holder of the private key
	// matching ed25519_public may register (or update) the peer whose
	// ID is that key. The signature covers every field that names or
	// addresses the peer plus a fresh timestamp, and this check runs
	// before any registry write, so a rejected registration changes
	// nothing.
	now := time.Now().Unix()
	claims := crypto.RegisterClaims{
		NetworkID:     req.NetworkId,
		Name:          req.Name,
		Ed25519Public: req.Ed25519Public,
		X25519Public:  req.X25519Public,
		Endpoint:      req.Endpoint,
		SubnetRoutes:  req.SubnetRoutes,
		TimestampUnix: req.TimestampUnix,
	}
	if err := crypto.VerifyRegisterSignature(ed25519.PublicKey(ed25519Bytes), req.Signature, claims, now); err != nil {
		// Log the detailed reason locally for debugging (e.g. clock skew),
		// but return a uniform message to the client.
		log.Printf("Register verification failed: %v (check system clock if timestamp error)", err)
		return nil, status.Error(codes.Unauthenticated, errRegisterAuth)
	}
	if !s.seen.firstUse(req.Signature, time.Now()) {
		return nil, status.Error(codes.Unauthenticated, errRegisterAuth)
	}

	// Peers resolve each other by name over DNS and dial the endpoint, so
	// both must be well formed.
	if !validPeerName(req.Name) {
		return nil, status.Errorf(codes.InvalidArgument, "name must be a DNS label: 1-63 letters, digits or hyphens, not starting or ending with a hyphen")
	}
	if req.Endpoint != "" {
		ep, err := netip.ParseAddrPort(req.Endpoint)
		if err != nil || ep.Port() == 0 || ep.Addr().IsUnspecified() || ep.Addr().IsMulticast() {
			return nil, status.Errorf(codes.InvalidArgument, "endpoint must be ip:port")
		}
	}

	// Validate and policy-check each advertised subnet route.
	var parsedRoutes []netip.Prefix
	for _, r := range req.SubnetRoutes {
		prefix, err := netip.ParsePrefix(r)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid subnet_route %q: %v", r, err)
		}
		if err := s.subnet.Allow(ctx, req.NetworkId, prefix); err != nil {
			return nil, status.Errorf(codes.PermissionDenied, "subnet route %q not permitted: %v", r, err)
		}
		parsedRoutes = append(parsedRoutes, prefix)
	}

	rec := peerRecord{
		ID:            peerID,
		Name:          req.Name,
		Ed25519Public: req.Ed25519Public,
		X25519Public:  req.X25519Public,
		Endpoint:      req.Endpoint,
		SubnetRoutes:  req.SubnetRoutes,
		RegisteredAt:  time.Now().Unix(),
		LastSeen:      time.Now().Unix(),
	}

	vpnAddr, err := s.registry.RegisterPeer(rec, req.NetworkId, machineLimit)
	if err != nil {
		if errors.Is(err, ErrPeerIDTaken) || errors.Is(err, ErrPeerKeyMismatch) {
			return nil, status.Errorf(codes.AlreadyExists, "%v", err)
		}
		if err == ErrMachineLimit {
			_ = s.audit.Log(ctx, coordcore.AuditEvent{
				Kind:      coordcore.AuditRegistrationRejected,
				AccountID: acc.ID,
				NetworkID: req.NetworkId,
				Detail:    "machine limit reached",
				At:        time.Now(),
			})
			return nil, status.Errorf(codes.ResourceExhausted, "machine limit reached")
		}
		if errors.Is(err, ErrAddressSpaceExhausted) {
			return nil, status.Errorf(codes.ResourceExhausted, "no free addresses in network")
		}
		return nil, status.Errorf(codes.Internal, "register peer: %v", err)
	}

	_ = s.accounts.RecordActivity(ctx, acc.ID)
	_ = s.audit.Log(ctx, coordcore.AuditEvent{
		Kind:      coordcore.AuditPeerRegistered,
		AccountID: acc.ID,
		NetworkID: req.NetworkId,
		PeerID:    peerID,
		At:        time.Now(),
	})

	// Fire lifecycle hooks for each advertised subnet.
	net, _, _ := s.registry.GetNetwork(req.NetworkId)
	peer := coordcore.Peer{ID: peerID, Name: req.Name, VPNAddr: vpnAddr, NetworkID: req.NetworkId}
	s.hooks.OnPeerRegistered(ctx, peer, net)
	for _, pfx := range parsedRoutes {
		s.hooks.OnSubnetRouteAdvertised(ctx, peer, pfx)
	}

	// A registration starts a new run of the peer. Signals held until now
	// were meant for the previous one and would mislead this one. This must
	// happen before the JOIN below makes others signal it again.
	s.bus.DropPendingSignals(peerID)

	// Fetch current network policy for the Register response.
	policyEnvelope, _, err := s.registry.GetNetworkPolicy(req.NetworkId)
	if err != nil {
		// Watch sends it too, and fails there until it can be read.
		log.Printf("register: read network policy for %s: %v", req.NetworkId, err)
	}

	// Publish JOIN event to all watchers in this network.
	s.bus.Publish(req.NetworkId, &coordv1.PeerEvent{
		Type: coordv1.EventType_JOIN,
		Peer: &coordv1.Peer{
			Id:            peerID,
			Name:          req.Name,
			VpnAddr:       vpnAddr.String(),
			Ed25519Public: req.Ed25519Public,
			X25519Public:  req.X25519Public,
			Endpoint:      req.Endpoint,
			SubnetRoutes:  req.SubnetRoutes,
		},
	})

	return &coordv1.RegisterResponse{
		VpnAddr:       vpnAddr.String(),
		PeerId:        peerID,
		NetworkId:     req.NetworkId,
		NetworkCidr:   net.CIDR.String(),
		NetworkPolicy: policyEnvelope,
	}, nil
}

// ListPeers returns all peers in the network.
func (s *Server) ListPeers(ctx context.Context, req *coordv1.ListPeersRequest) (*coordv1.ListPeersResponse, error) {
	acc, err := s.accounts.Resolve(ctx, req.Token)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "invalid token")
	}
	if err := s.authorizeNetwork(req.NetworkId, acc.ID); err != nil {
		return nil, err
	}

	peers, err := s.registry.ListPeers(req.NetworkId)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list peers: %v", err)
	}

	var out []*coordv1.Peer
	for _, p := range peers {
		out = append(out, &coordv1.Peer{
			Id:            p.ID,
			Name:          p.Name,
			VpnAddr:       p.VPNAddr,
			Ed25519Public: p.Ed25519Public,
			X25519Public:  p.X25519Public,
			Endpoint:      p.Endpoint,
			SubnetRoutes:  p.SubnetRoutes,
		})
	}
	return &coordv1.ListPeersResponse{Peers: out}, nil
}

// Watch streams PeerEvents and signals for the network until the client disconnects.
// If req.PeerId is set, signals addressed to that peer are also delivered.
func (s *Server) Watch(req *coordv1.WatchRequest, stream coordv1.Coord_WatchServer) error {
	ctx := stream.Context()
	acc, err := s.accounts.Resolve(ctx, req.Token)
	if err != nil {
		return status.Errorf(codes.Unauthenticated, "invalid token")
	}

	if err := s.authorizeNetwork(req.NetworkId, acc.ID); err != nil {
		return err
	}
	if req.PeerId != "" {
		// A Watch may only name a peer registered in the requested network,
		// and only that peer may: it receives the peer's signals and keeps
		// it marked online.
		rec, err := s.authorizePeer(req.PeerId, req.NetworkId, acc.ID)
		if err != nil {
			return err
		}
		claims := crypto.WatchClaims(req.PeerId, req.NetworkId, req.TimestampUnix)
		if err := s.verifyCall(rec, req.Signature, claims); err != nil {
			return err
		}
	}

	// A peer with an active Watch stream is online: track it so the TTL
	// sweep skips it, and keep its LastSeen fresh for the whole connection.
	if req.PeerId != "" {
		s.markConnected(req.PeerId)
		defer s.markDisconnected(req.PeerId)
		s.keepLastSeenFresh(ctx, req.PeerId)
	}

	// Subscribe before snapshotting so we cannot miss a JOIN that arrives
	// between the snapshot and the first Recv on the stream.
	ch := s.bus.Subscribe(req.NetworkId)
	defer s.bus.Unsubscribe(req.NetworkId, ch)

	// Subscribe to peer-to-peer signals if the caller identified itself.
	var sigCh <-chan signalMsg
	if req.PeerId != "" {
		sc := s.bus.SubscribeSignals(req.PeerId)
		sigCh = sc
		defer s.bus.UnsubscribeSignals(req.PeerId, sc)
	}

	// Subscribe to policy changes before reading the current policy, so a push
	// in between is not missed.
	policyCh := s.bus.SubscribePolicy(req.NetworkId)
	defer s.bus.UnsubscribePolicy(req.NetworkId, policyCh)
	if err := s.sendNetworkPolicy(req.NetworkId, stream); err != nil {
		return err
	}

	// Send the current peer list as synthetic JOIN events. Any peer that
	// registered before our bus subscription is in this snapshot; any peer
	// that registered after is already queued in ch. Duplicates are
	// idempotent on the client (Upsert). This closes the ListPeers→Watch
	// race without requiring a separate RPC from the client.
	if peers, err := s.registry.ListPeers(req.NetworkId); err == nil {
		for _, p := range peers {
			if p.ID == req.PeerId {
				continue
			}
			ev := &coordv1.PeerEvent{
				Type: coordv1.EventType_JOIN,
				Peer: &coordv1.Peer{
					Id:            p.ID,
					Name:          p.Name,
					VpnAddr:       p.VPNAddr,
					Ed25519Public: p.Ed25519Public,
					X25519Public:  p.X25519Public,
					Endpoint:      p.Endpoint,
					SubnetRoutes:  p.SubnetRoutes,
				},
			}
			if err := stream.Send(ev); err != nil {
				return err
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(ev); err != nil {
				return err
			}
		case <-policyCh:
			if err := s.sendNetworkPolicy(req.NetworkId, stream); err != nil {
				return err
			}
		case sig, ok := <-sigCh:
			if !ok {
				return nil
			}
			ev := &coordv1.PeerEvent{
				Type: coordv1.EventType_SIGNAL,
				Signal: &coordv1.SignalEvent{
					FromPeerId: sig.FromPeerID,
					Payload:    sig.Payload,
				},
			}
			if err := stream.Send(ev); err != nil {
				return err
			}
		}
	}
}

// SendSignal relays an opaque signal from one peer to another. The sender
// must be a registered peer of the authenticated account and the recipient
// a registered peer of the same network, so a valid token cannot be used to
// impersonate another peer or to reach peers of other networks. Payloads
// above maxSignalPayload are rejected.
func (s *Server) SendSignal(ctx context.Context, req *coordv1.SendSignalRequest) (*coordv1.SendSignalResponse, error) {
	acc, err := s.accounts.Resolve(ctx, req.Token)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "invalid token")
	}
	// The payload cap bounds the memory the pending store-and-forward can
	// occupy; oversized signals are rejected outright.
	if len(req.Payload) > maxSignalPayload {
		return nil, status.Errorf(codes.InvalidArgument, "signal payload exceeds %d bytes", maxSignalPayload)
	}
	// The caller may only signal as a peer in a network owned by its
	// account, and only to a peer in the same network.
	from, err := s.authorizePeer(req.FromPeerId, "", acc.ID)
	if err != nil {
		return nil, err
	}
	claims := crypto.SendSignalClaims(req.FromPeerId, req.ToPeerId, req.Payload, req.TimestampUnix)
	if err := s.verifyCall(from, req.Signature, claims); err != nil {
		return nil, err
	}
	to, err := s.authorizePeer(req.ToPeerId, "", acc.ID)
	if err != nil {
		return nil, err
	}
	if from.NetworkID != to.NetworkID {
		return nil, errPeerNotFound
	}
	// The recipient is registered: hold the signal briefly if it has not
	// opened its Watch stream yet (it registers first, then watches).
	s.bus.SendSignal(req.FromPeerId, req.ToPeerId, req.Payload, true)
	return &coordv1.SendSignalResponse{}, nil
}

// Leave removes a peer from the registry. The peer must belong to a network
// owned by the authenticated account.
func (s *Server) Leave(ctx context.Context, req *coordv1.LeaveRequest) (*coordv1.LeaveResponse, error) {
	acc, err := s.accounts.Resolve(ctx, req.Token)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "invalid token")
	}

	rec, err := s.authorizePeer(req.PeerId, "", acc.ID)
	if err != nil {
		return nil, err
	}
	// Only the peer itself may leave: the token is shared by every peer of
	// the account and peer IDs are public.
	if err := s.verifyCall(rec, req.Signature, crypto.LeaveClaims(req.PeerId, req.TimestampUnix)); err != nil {
		return nil, err
	}

	removed, err := s.registry.RemovePeer(req.PeerId)
	if err != nil {
		return nil, status.Errorf(codes.NotFound, "peer not found")
	}

	vpnAddr, _ := netip.ParseAddr(removed.VPNAddr)
	net, _, _ := s.registry.GetNetwork(removed.NetworkID)
	peer := coordcore.Peer{ID: removed.ID, Name: removed.Name, VPNAddr: vpnAddr, NetworkID: removed.NetworkID}
	s.hooks.OnPeerLeft(ctx, peer, net)

	_ = s.audit.Log(ctx, coordcore.AuditEvent{
		Kind:      coordcore.AuditPeerLeft,
		AccountID: acc.ID,
		NetworkID: removed.NetworkID,
		PeerID:    removed.ID,
		At:        time.Now(),
	})

	s.bus.DropPendingSignals(removed.ID)
	s.bus.Publish(removed.NetworkID, &coordv1.PeerEvent{
		Type: coordv1.EventType_LEAVE,
		Peer: &coordv1.Peer{Id: removed.ID, Name: removed.Name},
	})

	return &coordv1.LeaveResponse{}, nil
}

// sendNetworkPolicy sends the network's current policy, if there is one. A
// read failure ends the stream so that the peer reconnects and asks again.
func (s *Server) sendNetworkPolicy(networkID string, stream coordv1.Coord_WatchServer) error {
	envelope, _, err := s.registry.GetNetworkPolicy(networkID)
	if err != nil {
		log.Printf("watch: read network policy for %s: %v", networkID, err)
		return status.Error(codes.Internal, "read network policy")
	}
	if len(envelope) == 0 {
		return nil
	}
	return stream.Send(&coordv1.PeerEvent{
		Type:          coordv1.EventType_NETWORK_POLICY,
		NetworkPolicy: &coordv1.NetworkPolicyEvent{Envelope: envelope},
	})
}

// PushNetworkPolicy uploads a signed network policy envelope for the
// network the token belongs to. The envelope is stored as an opaque blob.
// The server verifies the envelope header (magic, format version, length),
// checks the size cap (256 KiB), verifies the envelope signature against
// the network's pinned admin keys, and that the policy version is strictly
// greater than the currently stored version. The server never parses the
// policy payload — verification and enforcement happen on peers.
func (s *Server) PushNetworkPolicy(ctx context.Context, req *coordv1.PushNetworkPolicyRequest) (*coordv1.PushNetworkPolicyResponse, error) {
	acc, err := s.accounts.Resolve(ctx, req.Token)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "invalid token")
	}

	if err := s.authorizeNetwork(req.NetworkId, acc.ID); err != nil {
		return nil, err
	}

	// Verify the caller is a registered peer in this network.
	rec, err := s.authorizePeer(req.PeerId, req.NetworkId, acc.ID)
	if err != nil {
		return nil, err
	}

	// Verify the call signature.
	claims := crypto.PushNetworkPolicyClaims(req.PeerId, req.NetworkId, req.Envelope, req.TimestampUnix)
	if err := s.verifyCall(rec, req.Signature, claims); err != nil {
		return nil, err
	}

	// Check envelope size cap (defense in depth — registry also checks).
	if len(req.Envelope) > maxNetworkPolicySize {
		return nil, status.Errorf(codes.InvalidArgument, "policy envelope exceeds %d bytes", maxNetworkPolicySize)
	}

	// Get the network's pinned admin keys.
	adminKeys, err := s.registry.GetNetworkAdminKeys(req.NetworkId)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "get admin keys: %v", err)
	}
	if len(adminKeys) == 0 {
		return nil, status.Errorf(codes.FailedPrecondition, "no admin keys pinned for this network; cannot push policy")
	}

	// Verify the envelope signature and that the signer is a pinned admin key.
	signerPubKey, err := acl.VerifyEnvelopeSignatureAndSigner(req.Envelope, adminKeys)
	if err != nil {
		_ = s.audit.Log(ctx, coordcore.AuditEvent{
			Kind:      coordcore.AuditNetworkPolicyRejected,
			AccountID: acc.ID,
			NetworkID: req.NetworkId,
			PeerID:    req.PeerId,
			Detail:    "network policy push rejected: " + err.Error(),
			At:        time.Now(),
		})
		return nil, status.Errorf(codes.InvalidArgument, "invalid policy envelope: %v", err)
	}

	// Extract version from envelope header (without full parsing).
	version, err := acl.ExtractPolicyVersionFromEnvelope(req.Envelope)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid policy envelope: %v", err)
	}

	// Store the envelope. Registry enforces version monotonicity.
	newVersion, err := s.registry.SetNetworkPolicy(req.NetworkId, req.Envelope, version)
	if err != nil {
		if errors.Is(err, ErrPolicyVersionNotHigher) {
			return nil, status.Errorf(codes.FailedPrecondition, "%v", err)
		}
		if errors.Is(err, ErrPolicySizeExceeded) {
			return nil, status.Errorf(codes.InvalidArgument, "%v", err)
		}
		return nil, status.Errorf(codes.Internal, "store network policy: %v", err)
	}

	// Each watcher then sends the stored policy to its peer.
	s.bus.NotifyPolicy(req.NetworkId)

	_ = s.audit.Log(ctx, coordcore.AuditEvent{
		Kind:      coordcore.AuditNetworkPolicyPushed,
		AccountID: acc.ID,
		NetworkID: req.NetworkId,
		PeerID:    req.PeerId,
		Detail:    fmt.Sprintf("network policy pushed (version %d, signer %s)", newVersion, acl.FormatPeerKey(signerPubKey)),
		At:        time.Now(),
	})

	return &coordv1.PushNetworkPolicyResponse{Version: int32(newVersion)}, nil
}
