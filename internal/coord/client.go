// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: BUSL-1.1
package coord

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"

	"crypto/tls"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	coordv1 "github.com/veldmesh/veld/gen/veld/coord/v1"
	"github.com/veldmesh/veld/internal/crypto"
	"github.com/veldmesh/veld/internal/peer"
)

const (
	retryMin = 2 * time.Second
	retryMax = 60 * time.Second
)

// jitterBackoff applies full jitter to a backoff duration: a uniform random
// value in [0, backoff). This prevents thundering-herd reconnects when many
// clients lose their coord connection at once.

func jitterBackoff(backoff time.Duration) time.Duration {
	return time.Duration(rand.Float64() * float64(backoff))
}

// Config configures the coord client.
type Config struct {
	ServerAddr   string           // gRPC address, e.g. "coord.example.com:50051"
	NetworkID    string           // UUID of the network to join
	Token        string           // auth token
	Identity     *crypto.Identity // local Ed25519/X25519 identity
	LocalName    string           // peer name to register (typically hostname)
	Endpoint     string           // UDP endpoint to advertise, e.g. "1.2.3.4:51820"
	SubnetRoutes []string         // CIDR prefixes to advertise (e.g. "192.168.1.0/24")
	PeerTable    *peer.Table      // peer table kept in sync with coord server events
	TLSInsecure  bool             // connect without TLS at all (plaintext; testing only)
}

// Client maintains a live connection to the coord server, registers the local
// daemon, and keeps the peer table in sync with Join/Leave/EndpointUpdate events.
// Reconnects automatically with exponential backoff and jitter on transient errors.
type Client struct {
	cfg Config

	mu          sync.Mutex
	vpnAddr     netip.Addr
	peerID      string
	networkCidr string
	lastTS      int64 // last timestamp signed into Register/Watch/Leave

	gcMu sync.Mutex
	gc   coordv1.CoordClient // set when connected; nil when not

	cancel context.CancelFunc
	wg     sync.WaitGroup

	// Callbacks invoked on peer table changes. Set before calling Start.
	OnPeerAdded   func(e *peer.Entry)
	OnPeerRemoved func(id [32]byte)
	// OnSignal is called when an opaque signal arrives addressed to this peer.
	OnSignal func(fromPeerID string, payload []byte)
	// OnRouteUpdate is called when a peer's advertised subnet routes change.
	// routes is the new set of prefixes (empty slice means peer removed all routes).
	OnRouteUpdate func(peerID [32]byte, routes []netip.Prefix)
	// OnVPNAddrAssigned is called when the coordinator assigns a VPN address
	// to this daemon. It provides the assigned VPN address and the network CIDR
	// (empty string if the server did not provide one).
	OnVPNAddrAssigned func(vpnAddr netip.Addr, networkCIDR string)
	// OnNetworkPolicy is called when the coordinator sends a network policy
	// envelope (on Register, initial Watch snapshot, or policy update).
	OnNetworkPolicy func(envelope []byte)
}

// New creates a Client. Call Start to connect.
func New(cfg Config) *Client {
	return &Client{cfg: cfg}
}

// VPNAddr returns the VPN address assigned by the coord server after a successful
// registration. Returns the zero value until Start has completed a registration.
func (c *Client) VPNAddr() netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.vpnAddr
}

// PeerID returns the hex-encoded peer ID assigned by the coord server.
// Returns "" until Start has completed a registration.
func (c *Client) PeerID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.peerID
}

// NetworkCIDR returns the network CIDR prefix reported by the coordinator.
// Returns "" until Start has completed a registration.
func (c *Client) NetworkCIDR() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.networkCidr
}

// Start connects to the coord server and begins maintaining the peer table.
// Returns immediately; all work runs in a background goroutine.
func (c *Client) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.wg.Add(1)
	go c.run(ctx)
}

// Stop cancels the background goroutine and sends Leave to the coord server.
// Call Wait to block until the goroutine has exited.
func (c *Client) Stop() {
	if c.cancel != nil {
		c.cancel()
	}
}

// Wait blocks until the background goroutine has exited.
func (c *Client) Wait() {
	c.wg.Wait()
}

// SendSignal sends an opaque signal to another peer via the coord server.
// Returns immediately with an error if not yet connected.
func (c *Client) SendSignal(ctx context.Context, toPeerID string, payload []byte) error {
	c.gcMu.Lock()
	gc := c.gc
	c.gcMu.Unlock()
	if gc == nil {
		return errors.New("coord client not connected")
	}
	c.mu.Lock()
	fromPeerID := c.peerID
	token := c.cfg.Token
	c.mu.Unlock()
	ts := time.Now().Unix()
	_, err := gc.SendSignal(ctx, &coordv1.SendSignalRequest{
		Token:         token,
		FromPeerId:    fromPeerID,
		ToPeerId:      toPeerID,
		Payload:       payload,
		TimestampUnix: ts,
		Signature: crypto.SignCall(c.cfg.Identity.Ed25519Private,
			crypto.SendSignalClaims(fromPeerID, toPeerID, payload, ts)),
	})
	return err
}

// PushNetworkPolicy uploads a signed network policy envelope to the coordinator.
// Returns the version of the stored policy.
func (c *Client) PushNetworkPolicy(ctx context.Context, envelope []byte) (int, error) {
	c.gcMu.Lock()
	gc := c.gc
	c.gcMu.Unlock()
	if gc == nil {
		return 0, errors.New("coord client not connected")
	}
	c.mu.Lock()
	peerID := c.peerID
	token := c.cfg.Token
	networkID := c.cfg.NetworkID
	c.mu.Unlock()
	if peerID == "" {
		return 0, errors.New("not registered yet")
	}
	ts := time.Now().Unix()
	resp, err := gc.PushNetworkPolicy(ctx, &coordv1.PushNetworkPolicyRequest{
		NetworkId:     networkID,
		Token:         token,
		PeerId:        peerID,
		Envelope:      envelope,
		TimestampUnix: ts,
		Signature: crypto.SignCall(c.cfg.Identity.Ed25519Private,
			crypto.PushNetworkPolicyClaims(peerID, networkID, envelope, ts)),
	})
	if err != nil {
		return 0, err
	}
	return int(resp.Version), nil
}

func (c *Client) run(ctx context.Context) {
	defer c.wg.Done()

	opts := []grpc.DialOption{}
	if c.cfg.TLSInsecure {
		// tls_insecure does not skip certificate checks: it turns TLS off.
		log.Printf("warning: tls_insecure is set: connecting to %s without TLS; the token and all peer data are sent in plaintext", c.cfg.ServerAddr)
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{})))
	}

	grpcConn, err := grpc.NewClient(c.cfg.ServerAddr, opts...)
	if err != nil {
		return
	}
	defer func() { _ = grpcConn.Close() }()
	gc := coordv1.NewCoordClient(grpcConn)

	c.gcMu.Lock()
	c.gc = gc
	c.gcMu.Unlock()
	defer func() {
		c.gcMu.Lock()
		c.gc = nil
		c.gcMu.Unlock()
	}()

	backoff := retryMin
	for ctx.Err() == nil {
		if err := c.registerAndWatch(ctx, gc); err == nil {
			break // nil means ctx was cancelled — normal shutdown
		}
		// Transient error: wait with jitter then retry.
		// Use full jitter: random value in [0, backoff].
		jitter := jitterBackoff(backoff)
		select {
		case <-ctx.Done():
		case <-time.After(jitter):
		}
		if backoff < retryMax {
			backoff *= 2
			if backoff > retryMax {
				backoff = retryMax
			}
		}
	}

	c.sendLeave(gc)
}

// nextTimestamp returns the timestamp to sign into a Register, Watch or
// Leave request: the current unix time, but always later than the last one.
// Ed25519 signatures are deterministic and the coord server accepts each
// signature once, so a retry within the same second must not sign the same
// message again.
func (c *Client) nextTimestamp() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	ts := time.Now().Unix()
	if ts <= c.lastTS {
		ts = c.lastTS + 1
	}
	c.lastTS = ts
	return ts
}

// registerAndWatch runs one registration+watch cycle.
// Returns nil if ctx was cancelled (clean stop), non-nil for transient errors.
func (c *Client) registerAndWatch(ctx context.Context, gc coordv1.CoordClient) error {
	ed25519B64 := base64.StdEncoding.EncodeToString(c.cfg.Identity.Ed25519Public)
	x25519B64 := base64.StdEncoding.EncodeToString(c.cfg.Identity.X25519Public[:])

	// Register is always signed with the machine Ed25519 key, proving
	// possession of the private key behind the peer ID: the coord
	// server rejects an unsigned Register. The signature covers every
	// field that names or addresses the peer plus a fresh timestamp.
	ts := c.nextTimestamp()
	req := &coordv1.RegisterRequest{
		NetworkId:     c.cfg.NetworkID,
		Token:         c.cfg.Token,
		Name:          c.cfg.LocalName,
		Ed25519Public: ed25519B64,
		X25519Public:  x25519B64,
		Endpoint:      c.cfg.Endpoint,
		SubnetRoutes:  c.cfg.SubnetRoutes,
		TimestampUnix: ts,
	}
	req.Signature = crypto.SignRegister(c.cfg.Identity.Ed25519Private, crypto.RegisterClaims{
		NetworkID:     req.NetworkId,
		Name:          req.Name,
		Ed25519Public: req.Ed25519Public,
		X25519Public:  req.X25519Public,
		Endpoint:      req.Endpoint,
		SubnetRoutes:  req.SubnetRoutes,
		TimestampUnix: req.TimestampUnix,
	})

	resp, err := gc.Register(ctx, req)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}

	vpnAddr, err := netip.ParseAddr(resp.VpnAddr)
	if err != nil {
		return err
	}

	cidr := resp.NetworkCidr

	c.mu.Lock()
	c.vpnAddr = vpnAddr
	c.peerID = resp.PeerId
	c.networkCidr = cidr
	c.mu.Unlock()

	// Handle network policy from Register response
	if len(resp.NetworkPolicy) > 0 && c.OnNetworkPolicy != nil {
		c.OnNetworkPolicy(resp.NetworkPolicy)
	}

	// Notify about VPN address assignment so the daemon can create its TUN.
	if c.OnVPNAddrAssigned != nil {
		c.OnVPNAddrAssigned(vpnAddr, cidr)
	}

	// Stream peer events (and signals addressed to us) until ctx is cancelled.
	// The server sends a synthetic JOIN snapshot of current peers at stream
	// start, so no separate ListPeers call is needed.
	ts = c.nextTimestamp()
	stream, err := gc.Watch(ctx, &coordv1.WatchRequest{
		NetworkId:     c.cfg.NetworkID,
		Token:         c.cfg.Token,
		PeerId:        resp.PeerId,
		TimestampUnix: ts,
		Signature: crypto.SignCall(c.cfg.Identity.Ed25519Private,
			crypto.WatchClaims(resp.PeerId, c.cfg.NetworkID, ts)),
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}

	myID := resp.PeerId
	for {
		ev, err := stream.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		c.handleEvent(ev, myID)
	}
}

func (c *Client) handleEvent(ev *coordv1.PeerEvent, myID string) {
	if ev.Type == coordv1.EventType_SIGNAL {
		if ev.Signal != nil && c.OnSignal != nil {
			c.OnSignal(ev.Signal.FromPeerId, ev.Signal.Payload)
		}
		return
	}
	// A policy event names no peer, so it must be handled before the check below.
	if ev.Type == coordv1.EventType_NETWORK_POLICY {
		if ev.NetworkPolicy != nil && c.OnNetworkPolicy != nil {
			c.OnNetworkPolicy(ev.NetworkPolicy.Envelope)
		}
		return
	}
	if ev.Peer == nil || ev.Peer.Id == myID {
		return
	}
	switch ev.Type {
	case coordv1.EventType_JOIN:
		entry := peerFromProto(ev.Peer)
		if entry == nil {
			return
		}
		if !c.cfg.PeerTable.Upsert(entry) {
			// Another peer already holds this VPN address.
			return
		}
		if c.OnPeerAdded != nil {
			c.OnPeerAdded(entry)
		}

	case coordv1.EventType_ENDPOINT_UPDATE:
		if ev.Peer.Endpoint == "" {
			return
		}
		ep, err := netip.ParseAddrPort(ev.Peer.Endpoint)
		if err != nil {
			return
		}
		id, ok := hexToID(ev.Peer.Id)
		if !ok {
			return
		}
		c.cfg.PeerTable.UpdateEndpoint(id, ep)

	case coordv1.EventType_LEAVE:
		id, ok := hexToID(ev.Peer.Id)
		if !ok {
			return
		}
		// The callback still needs the entry (its routes), so remove it
		// from the table afterwards.
		if c.OnPeerRemoved != nil {
			c.OnPeerRemoved(id)
		}
		c.cfg.PeerTable.Remove(id)

	case coordv1.EventType_ROUTE_UPDATE:
		id, ok := hexToID(ev.Peer.Id)
		if !ok {
			return
		}
		var routes []netip.Prefix
		for _, r := range ev.Peer.SubnetRoutes {
			if pfx, err := netip.ParsePrefix(r); err == nil {
				routes = append(routes, pfx)
			}
		}
		if c.OnRouteUpdate != nil {
			c.OnRouteUpdate(id, routes)
		}
	}
}

func (c *Client) sendLeave(gc coordv1.CoordClient) {
	c.mu.Lock()
	pid := c.peerID
	c.mu.Unlock()
	if pid == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ts := c.nextTimestamp()
	_, _ = gc.Leave(ctx, &coordv1.LeaveRequest{
		Token:         c.cfg.Token,
		PeerId:        pid,
		TimestampUnix: ts,
		Signature:     crypto.SignCall(c.cfg.Identity.Ed25519Private, crypto.LeaveClaims(pid, ts)),
	})
}

// peerFromProto converts a proto Peer to a peer.Entry.
// Returns nil if required fields are missing or malformed (e.g. non-32-byte keys).
func peerFromProto(p *coordv1.Peer) *peer.Entry {
	ed25519Bytes, err := base64.StdEncoding.DecodeString(p.Ed25519Public)
	if err != nil || len(ed25519Bytes) != 32 {
		return nil
	}
	x25519Bytes, err := base64.StdEncoding.DecodeString(p.X25519Public)
	if err != nil || len(x25519Bytes) != 32 {
		return nil
	}
	vpnAddr, err := netip.ParseAddr(p.VpnAddr)
	if err != nil {
		return nil
	}

	var id, x25519 [32]byte
	copy(id[:], ed25519Bytes)
	copy(x25519[:], x25519Bytes)

	var routes []netip.Prefix
	for _, r := range p.SubnetRoutes {
		if pfx, err := netip.ParsePrefix(r); err == nil {
			routes = append(routes, pfx)
		}
	}

	e := &peer.Entry{ID: id, X25519Pub: x25519, VPNAddr: vpnAddr, Name: p.Name, SubnetRoutes: routes}
	if p.Endpoint != "" {
		if ep, err := netip.ParseAddrPort(p.Endpoint); err == nil {
			e.SetEndpoint(ep)
		}
	}
	return e
}

// hexToID decodes a 64-hex-char (32-byte) peer ID.
func hexToID(s string) ([32]byte, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return [32]byte{}, false
	}
	var id [32]byte
	copy(id[:], b)
	return id, true
}
