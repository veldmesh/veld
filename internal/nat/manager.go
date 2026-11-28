// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT

// Package nat implements NAT hole-punching for Veld peers.
//
// Flow:
//  1. When a peer is discovered via coord (OnPeerAdded), call Manager.Start.
//  2. The manager gathers local candidates (host IPs + optional STUN).
//  3. Candidates are JSON-marshalled, encrypted for the peer's X25519 key,
//     signed with our Ed25519 identity key, and sent via coord SendSignal —
//     the coord server cannot read them, and the recipient authenticates
//     the sender end to end against the coord-registered key.
//  4. The peer does the same concurrently.
//  5. Upon receiving the peer's signal, each side sends UDP TypeNATProbe
//     packets (via the shared data-plane conn) to every remote candidate.
//  6. When a probe is received, a reply is sent. When a reply is received,
//     OnEndpointDiscovered is called with the validated remote AddrPort.
//     If probing times out without a confirmed endpoint (e.g. symmetric NAT
//     on both sides), OnPunchTimeout is called so the daemon can fall back
//     to a relay path (see internal/relay).
//  7. The daemon wires OnEndpointDiscovered → peer table update → handshake.
package nat

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/veldmesh/veld/internal/crypto"
	"github.com/veldmesh/veld/internal/peer"
)

const (
	probeTimeout         = 10 * time.Second
	probeSendInterval    = 100 * time.Millisecond
	signalResendInterval = 500 * time.Millisecond
	signalResendWindow   = probeTimeout // bound signal retransmission
	probeFlag            = uint32(0)    // outgoing probe
	replyFlag            = uint32(1)    // probe reply

	// maxCandidates caps the candidates taken from a peer's signal. Each
	// one is probed for probeTimeout, so an uncapped list would let a peer
	// direct a flood of probes at a third party.
	maxCandidates = 16

	// pendingMax caps how many distinct senders may have a sealed signal
	// envelope held at once (before the sender's session exists). Peer IDs
	// are public, so a member of the network could otherwise grow the hold
	// map without bound by signalling from IDs that never resolve to a
	// session. When the map is full, signals from new senders are dropped
	// silently — already-held envelopes are never evicted by newer ones.
	// A legitimate punch backlog is single-digit (at most one envelope per
	// sender), so this is orders of magnitude above any real need while
	// bounding held memory to pendingMax × signalMaxLen.
	pendingMax = 256
)

// Manager handles NAT hole-punch negotiation for all active peer pairs.
// One Manager is created per daemon and shared across all peers.
type Manager struct {
	conn       net.PacketConn
	localPort  uint16
	stunServer string // empty → skip STUN, host candidates only
	identity   *crypto.Identity
	peerTbl    *peer.Table // coord-synced peer table; authenticates signal senders

	// OnEndpointDiscovered is called when a reachable endpoint is confirmed
	// for a peer. The caller should update the peer table and initiate a
	// Noise handshake. Called at most once per Start invocation.
	OnEndpointDiscovered func(peerID [32]byte, ep netip.AddrPort)

	// OnPunchTimeout is called when hole punching for a peer times out
	// without a confirmed endpoint (e.g. both sides are behind symmetric
	// NATs). The caller should fall back to a relay path. Called at most
	// once per Start invocation.
	OnPunchTimeout func(peerID [32]byte)

	mu       sync.Mutex
	sessions map[[32]byte]*natSession
	// answers maps a peer's probe nonce to the reply tag for it. Entries
	// outlive the session: once one side has found the path it stops
	// negotiating, while the other may still be probing. Guarded by mu.
	answers map[[8]byte]probeAnswer
	// pending holds sealed signal envelopes that arrived before the session
	// for that peer was created. Keyed by sender peer ID; each is
	// authenticated against the peer table when Start is called. Bounded:
	// at most pendingMax senders, each envelope at most signalMaxLen bytes
	// and pre-filtered by holdableSignal, so abusive input cannot grow it
	// without limit.
	pending map[[32]byte][]byte
	// used is the digest of the last envelope a session took from each peer.
	// A peer repeats its signal for signalResendWindow, usually past the end
	// of our session; a repeat held as pending would be taken by the next
	// session, which may be talking to a restarted peer. It is deliberately
	// kept by Start and PeerRemoved, because late repeats arrive after both.
	// A new run's signal has its own nonce, so it never matches. At most
	// usedMax entries. Guarded by mu.
	used map[[32]byte][sha256.Size]byte
	// resend stops the retransmission of our latest signal to each peer.
	// Guarded by mu.
	resend map[[32]byte]context.CancelFunc
}

// usedMax bounds Manager.used, which otherwise keeps an entry for every peer
// ever negotiated with.
const usedMax = 4096

// rememberUsed records the signal taken from a peer, dropping another peer's
// entry when full. The caller holds m.mu.
func (m *Manager) rememberUsed(peerID [32]byte, digest [sha256.Size]byte) {
	if _, ok := m.used[peerID]; !ok && len(m.used) >= usedMax {
		for other := range m.used {
			delete(m.used, other)
			break
		}
	}
	m.used[peerID] = digest
}

// peerSignal is an authenticated signal payload and the digest of the
// envelope that carried it.
type peerSignal struct {
	plain  []byte
	digest [sha256.Size]byte
}

type natSession struct {
	peerID     [32]byte
	peerX25519 [32]byte
	sendFn     func([]byte) error

	probeNonce [8]byte             // random nonce identifies our probes
	signalIn   chan peerSignal     // receives decrypted peer signal payloads
	result     chan netip.AddrPort // receives the winning endpoint

	// Set under Manager.mu once the peer's signal has arrived.
	havePeer  bool
	peerNonce [8]byte                 // the peer's probe nonce
	remotes   map[netip.AddrPort]bool // candidates we probe

	cancel context.CancelFunc
}

// natSignalMsg is the JSON payload exchanged between peers via coord signals.
type natSignalMsg struct {
	ProbeNonce string   `json:"probe_nonce"` // hex-encoded 8 bytes
	Candidates []string `json:"candidates"`  // "ip:port" strings
}

// New creates a Manager. conn is the shared data-plane UDP connection.
// localPort must match the port that conn is listening on.
// stunServer is a "host:port" STUN server address; empty string disables STUN.
// peerTbl is the coord-synced peer table; a signal is only accepted if its
// sender is registered there and the signal carries that peer's valid
// Ed25519 signature.
func New(conn net.PacketConn, localPort uint16, stunServer string, identity *crypto.Identity, peerTbl *peer.Table) *Manager {
	return &Manager{
		conn:       conn,
		localPort:  localPort,
		stunServer: stunServer,
		identity:   identity,
		peerTbl:    peerTbl,
		sessions:   make(map[[32]byte]*natSession),
		answers:    make(map[[8]byte]probeAnswer),
		pending:    make(map[[32]byte][]byte),
		used:       make(map[[32]byte][sha256.Size]byte),
		resend:     make(map[[32]byte]context.CancelFunc),
	}
}

// Start begins NAT negotiation for entry.
// sendFn must call coord SendSignal with the provided sealed payload,
// addressed to entry's peer ID.
// Returns immediately; negotiation runs in the background.
// Calling Start for a peer that already has an active session is a no-op.
func (m *Manager) Start(ctx context.Context, e *peer.Entry, sendFn func([]byte) error) {
	m.mu.Lock()
	if _, exists := m.sessions[e.ID]; exists {
		m.mu.Unlock()
		return
	}

	var nonce [8]byte
	rand.Read(nonce[:])

	sessCtx, cancel := context.WithTimeout(ctx, probeTimeout+5*time.Second)
	sess := &natSession{
		peerID:     e.ID,
		peerX25519: e.X25519Pub,
		sendFn:     sendFn,
		probeNonce: nonce,
		signalIn:   make(chan peerSignal, 4),
		result:     make(chan netip.AddrPort, 1),
		cancel:     cancel,
	}
	m.sessions[e.ID] = sess

	// Drain any signal that arrived before this session was created.
	var buffered []byte
	if env, ok := m.pending[e.ID]; ok {
		buffered = env
		delete(m.pending, e.ID)
	}
	// An earlier session's signal must stop being repeated: the peer may have
	// restarted, and would take it for this session's.
	if stop, ok := m.resend[e.ID]; ok {
		stop()
	}
	resendCtx, stopResend := context.WithCancel(ctx)
	m.resend[e.ID] = stopResend
	m.mu.Unlock()

	if buffered != nil {
		if plain, ok := m.authenticateSignal(e.ID, buffered); ok {
			select {
			case sess.signalIn <- peerSignal{plain, sha256.Sum256(buffered)}:
			default:
			}
		}
	}

	go m.negotiate(sessCtx, resendCtx, sess)
}

// PeerRemoved forgets the negotiation with a peer that left: it ends any
// session, stops repeating our signal and drops a held one. When the peer
// returns, Start begins from nothing.
func (m *Manager) PeerRemoved(peerID [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess, ok := m.sessions[peerID]; ok {
		sess.cancel()
		delete(m.sessions, peerID)
	}
	if stop, ok := m.resend[peerID]; ok {
		stop()
		delete(m.resend, peerID)
	}
	delete(m.pending, peerID)
}

// DeliverSignal is called by the coord client's OnSignal callback.
// It authenticates the sender end to end — the envelope must carry a valid
// Ed25519 signature by the sender's coord-registered identity key within
// the replay window — and routes the decrypted payload to the matching peer
// session. If no session exists yet for the sender, the sealed envelope is
// held and authenticated when Start is called for that peer; the hold is
// bounded (holdableSignal pre-filter, at most pendingMax senders, each
// envelope at most signalMaxLen bytes) so it cannot be used for memory
// exhaustion. Unauthenticated or unholdable signals are dropped silently.
func (m *Manager) DeliverSignal(fromPeerID string, envelope []byte) {
	id, ok := hexToNatID(fromPeerID)
	if !ok {
		return
	}

	digest := sha256.Sum256(envelope)
	m.mu.Lock()
	if used, ok := m.used[id]; ok && used == digest {
		m.mu.Unlock()
		return // a repeat of a signal already acted on
	}
	sess, hasSess := m.sessions[id]
	if !hasSess {
		// No session yet: hold the sealed envelope, unless it could never
		// authenticate or the hold map is already at capacity. Start will
		// authenticate it against the peer table entry it was given.
		_, exists := m.pending[id]
		if !holdableSignal(envelope, time.Now().Unix()) || (!exists && len(m.pending) >= pendingMax) {
			m.mu.Unlock()
			return
		}
		m.pending[id] = envelope
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	if plain, ok := m.authenticateSignal(id, envelope); ok {
		select {
		case sess.signalIn <- peerSignal{plain, digest}:
		default:
		}
	}
}

// authenticateSignal verifies a sealed signal envelope from senderID and
// returns the decrypted payload. The sender must be present in the peer
// table (i.e. registered with coord for this network), the claimed sender
// must match the peer's registered Ed25519 key, and the signature and
// timestamp must be valid. Returns ok=false otherwise; invalid signals are
// dropped silently — no error responses, no per-connection details.
func (m *Manager) authenticateSignal(senderID [32]byte, envelope []byte) ([]byte, bool) {
	entry, known := m.peerTbl.LookupByID(senderID)
	if !known {
		return nil, false
	}
	enc, err := openSignal(envelope, senderID, m.localPeerID(), ed25519.PublicKey(entry.ID[:]), time.Now().Unix())
	if err != nil {
		return nil, false
	}
	plain, err := decryptSignal(enc, m.identity.X25519Private)
	if err != nil {
		return nil, false
	}
	return plain, true
}

// localPeerID is our peer ID as registered with coord: the raw Ed25519
// public key.
func (m *Manager) localPeerID() [32]byte {
	var id [32]byte
	copy(id[:], m.identity.Ed25519Public)
	return id
}

// HandleProbe is called by the dispatcher's OnNATProbePacket callback.
// pkt is the full 16-byte wire packet; addr is the sender.
func (m *Manager) HandleProbe(pkt []byte, addr net.Addr) {
	if len(pkt) < 16 {
		return
	}
	flags := binary.BigEndian.Uint32(pkt[4:8])
	var nonce [8]byte
	copy(nonce[:], pkt[8:16])

	if flags == probeFlag {
		// Incoming probe: answer only a probe from a peer we are
		// negotiating with, identified by the nonce it sent us in its
		// encrypted signal. The reply proves we know our own nonce too,
		// which never appears in this peer's probes.
		var reply []byte
		now := time.Now()
		m.mu.Lock()
		if a, ok := m.answers[nonce]; ok {
			if now.Before(a.expires) {
				reply = buildProbe(replyFlag, a.tag)
			} else {
				delete(m.answers, nonce)
			}
		}
		m.mu.Unlock()
		if reply != nil {
			m.conn.WriteTo(reply, addr) //nolint:errcheck
		}
		return
	}

	// Reply to one of our probes: it must come from a candidate we probed
	// and carry the tag only the peer can compute.
	ep, ok := addrToAddrPort(addr)
	if !ok {
		return
	}
	m.mu.Lock()
	for _, sess := range m.sessions {
		if sess.havePeer && sess.remotes[ep] && replyTag(sess.probeNonce, sess.peerNonce) == nonce {
			select {
			case sess.result <- ep:
			default:
			}
			break
		}
	}
	m.mu.Unlock()
}

// probeAnswer is the reply to send to probes carrying one peer nonce.
type probeAnswer struct {
	tag     [8]byte
	expires time.Time
}

// answerTTL bounds how long probes for a nonce are answered: the peer probes
// for at most probeTimeout after receiving our signal, which we retransmit
// for signalResendWindow.
const answerTTL = probeTimeout + signalResendWindow

// replyTag is the value a probe reply carries: a hash of the probed side's
// nonce and the replying side's nonce. Each side learns the other's nonce
// only from its encrypted signal, so someone who sees a cleartext probe
// cannot forge a reply to it.
func replyTag(probed, responder [8]byte) [8]byte {
	h := sha256.New()
	h.Write([]byte("veld-nat-reply-v1\x00"))
	h.Write(probed[:])
	h.Write(responder[:])
	var tag [8]byte
	copy(tag[:], h.Sum(nil))
	return tag
}

// usableCandidates parses a peer's candidate list, dropping malformed,
// duplicate and unroutable entries (port 0, unspecified, multicast or
// broadcast addresses), and keeps at most maxCandidates.
func usableCandidates(list []string) []netip.AddrPort {
	seen := make(map[netip.AddrPort]bool)
	var out []netip.AddrPort
	for _, s := range list {
		ep, err := netip.ParseAddrPort(s)
		if err != nil {
			continue
		}
		ep = netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())
		a := ep.Addr()
		if ep.Port() == 0 || a.IsUnspecified() || a.IsMulticast() ||
			a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || seen[ep] {
			continue
		}
		seen[ep] = true
		out = append(out, ep)
		if len(out) == maxCandidates {
			break
		}
	}
	return out
}

// negotiate runs one NAT negotiation session.
// sessCtx bounds the negotiation itself; parentCtx bounds signal
// retransmission, which intentionally outlives the session (see
// retransmitSignal).
func (m *Manager) negotiate(sessCtx, parentCtx context.Context, sess *natSession) {
	defer func() {
		sess.cancel()
		m.mu.Lock()
		// PeerRemoved and a later Start may have replaced this session.
		if m.sessions[sess.peerID] == sess {
			delete(m.sessions, sess.peerID)
		}
		m.mu.Unlock()
	}()

	// Gather local candidates.
	candidates := m.gatherCandidates(sessCtx)
	if len(candidates) == 0 {
		return
	}

	// Build and send our signal.
	msg := natSignalMsg{
		ProbeNonce: hex.EncodeToString(sess.probeNonce[:]),
		Candidates: make([]string, len(candidates)),
	}
	for i, c := range candidates {
		msg.Candidates[i] = c.String()
	}
	jsonPayload, err := json.Marshal(msg)
	if err != nil {
		return
	}
	enc, err := encryptSignal(jsonPayload, sess.peerX25519)
	if err != nil {
		return
	}
	// Sign the encrypted signal so the recipient can verify it really
	// comes from us before probing anything we advertised. The coord
	// channel is at-most-once, so the sealed signal is also retransmitted
	// for a bounded window; the replay window outlasts the retransmission
	// window, so the same envelope stays valid.
	sealed := sealSignal(enc, m.localPeerID(), sess.peerID, m.identity.Ed25519Private, time.Now().Unix())
	_ = sess.sendFn(sealed)
	go m.retransmitSignal(parentCtx, sess, sealed)

	// Wait for the peer's signal.
	var peerMsg natSignalMsg
	select {
	case <-sessCtx.Done():
		return
	case sig := <-sess.signalIn:
		m.mu.Lock()
		m.rememberUsed(sess.peerID, sig.digest)
		m.mu.Unlock()
		if err := json.Unmarshal(sig.plain, &peerMsg); err != nil {
			return
		}
	}

	// Parse the peer's probe nonce and candidates.
	peerNonceBytes, err := hex.DecodeString(peerMsg.ProbeNonce)
	if err != nil || len(peerNonceBytes) != 8 {
		return
	}
	var peerNonce [8]byte
	copy(peerNonce[:], peerNonceBytes)

	remotes := usableCandidates(peerMsg.Candidates)
	if len(remotes) == 0 {
		return
	}
	now := time.Now()
	m.mu.Lock()
	sess.peerNonce = peerNonce
	sess.remotes = make(map[netip.AddrPort]bool, len(remotes))
	for _, ep := range remotes {
		sess.remotes[ep] = true
	}
	sess.havePeer = true
	for n, a := range m.answers {
		if !now.Before(a.expires) {
			delete(m.answers, n)
		}
	}
	m.answers[peerNonce] = probeAnswer{tag: replyTag(peerNonce, sess.probeNonce), expires: now.Add(answerTTL)}
	m.mu.Unlock()

	// Probe all remote candidates simultaneously.
	// We also need to reply to the peer's probes (done by HandleProbe).
	probeCtx, probeCancel := context.WithTimeout(sessCtx, probeTimeout)
	defer probeCancel()

	probe := buildProbe(probeFlag, sess.probeNonce)
	for _, ep := range remotes {
		go func(target netip.AddrPort) {
			ticker := time.NewTicker(probeSendInterval)
			defer ticker.Stop()
			for {
				select {
				case <-probeCtx.Done():
					return
				case <-ticker.C:
					m.conn.WriteTo(probe, net.UDPAddrFromAddrPort(target)) //nolint:errcheck
				}
			}
		}(ep)
	}

	// Wait for a successful reply (delivered by HandleProbe).
	select {
	case <-probeCtx.Done():
		if errors.Is(sessCtx.Err(), context.Canceled) {
			return // the peer left, or the daemon is stopping
		}
		// Hole punching failed — hand off to the relay fallback path.
		if m.OnPunchTimeout != nil {
			m.OnPunchTimeout(sess.peerID)
		}
		return
	case ep := <-sess.result:
		if m.OnEndpointDiscovered != nil {
			m.OnEndpointDiscovered(sess.peerID, ep)
		}
	}
}

// retransmitSignal re-sends the session's sealed signal every
// signalResendInterval for signalResendWindow, or until ctx is cancelled.
//
// The coordination channel is at-most-once: the coord server silently drops
// a signal addressed to a peer whose Watch stream is not yet established (a
// normal race while both sides register) and drops signals when the
// recipient's buffer is full. A single send can therefore be lost.
//
// The retransmission window is deliberately independent of this session's
// lifetime: the session may end early (e.g. on local discovery) while the
// remote peer is still waiting for the signal it needs to start probing —
// local discovery proves reachability in one direction only. Receiving
// sessions ignore duplicate signals, so retransmission is safe.
func (m *Manager) retransmitSignal(ctx context.Context, sess *natSession, sealed []byte) {
	ctx, cancel := context.WithTimeout(ctx, signalResendWindow)
	defer cancel()
	ticker := time.NewTicker(signalResendInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = sess.sendFn(sealed)
		}
	}
}

// gatherCandidates returns all candidate endpoints this node can be reached at.
func (m *Manager) gatherCandidates(ctx context.Context) []netip.AddrPort {
	seen := make(map[netip.AddrPort]bool)
	var candidates []netip.AddrPort

	add := func(ep netip.AddrPort) {
		if ep.IsValid() && !seen[ep] {
			seen[ep] = true
			candidates = append(candidates, ep)
		}
	}

	// Primary: use the conn's own bound address if it's not 0.0.0.0.
	// This covers the common case where the conn is bound to a specific interface
	// or to the loopback address (tests).
	if laddr, ok := m.conn.LocalAddr().(*net.UDPAddr); ok {
		if ip, ok2 := netip.AddrFromSlice(laddr.IP); ok2 {
			ip = ip.Unmap()
			if ip.IsValid() && !ip.IsUnspecified() {
				add(netip.AddrPortFrom(ip, m.localPort))
			}
		}
	}

	// Host candidates: all non-loopback local IPs + the data-plane port.
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				var ip netip.Addr
				switch v := a.(type) {
				case *net.IPNet:
					if addr, ok := netip.AddrFromSlice(v.IP); ok {
						ip = addr.Unmap()
					}
				case *net.IPAddr:
					if addr, ok := netip.AddrFromSlice(v.IP); ok {
						ip = addr.Unmap()
					}
				}
				if ip.IsValid() && !ip.IsLoopback() && ip.Is4() {
					add(netip.AddrPortFrom(ip, m.localPort))
				}
			}
		}
	}

	// Fallback: if still no candidates, use loopback.
	if len(candidates) == 0 {
		add(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), m.localPort))
	}

	// Server-reflexive candidate via STUN (optional).
	if m.stunServer != "" {
		stunCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if srflx, err := QuerySTUN(stunCtx, m.stunServer); err == nil {
			// Combine the external IP from STUN with our local data-plane port.
			// Correct for full-cone and address-restricted cone NATs.
			add(netip.AddrPortFrom(srflx.Addr(), m.localPort))
		}
	}

	return candidates
}

// buildProbe assembles a 16-byte TypeNATProbe wire packet.
func buildProbe(flags uint32, nonce [8]byte) []byte {
	pkt := make([]byte, 16)
	binary.BigEndian.PutUint32(pkt[0:4], 0x05) // TypeNATProbe
	binary.BigEndian.PutUint32(pkt[4:8], flags)
	copy(pkt[8:16], nonce[:])
	return pkt
}

// addrToAddrPort converts a net.Addr to netip.AddrPort, normalising
// IPv4-mapped IPv6 addresses to plain IPv4.
func addrToAddrPort(a net.Addr) (netip.AddrPort, bool) {
	if ua, ok := a.(*net.UDPAddr); ok {
		ap := ua.AddrPort()
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		return ap, ap.IsValid()
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err == nil {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return ap, err == nil
}

// hexToNatID decodes a 64-hex-char peer ID to [32]byte.
func hexToNatID(s string) ([32]byte, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return [32]byte{}, false
	}
	var id [32]byte
	copy(id[:], b)
	return id, true
}
