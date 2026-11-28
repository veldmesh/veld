// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"sync"
	"time"

	coordv1 "github.com/veldmesh/veld/gen/veld/coord/v1"
)

// signalMsg is an opaque signal (ICE candidate etc.) from one peer to another.
type signalMsg struct {
	FromPeerID string
	ToPeerID   string
	Payload    []byte
}

// Limits for signals held for a registered peer whose Watch stream is not open
// yet. A client registers first and opens Watch afterwards; peers already
// watching see its JOIN in between and signal it immediately. Those signals
// used to be dropped, so the newcomer never received its peers' NAT
// candidates and hole punching succeeded on one side only.
const (
	pendingSignalTTL     = 30 * time.Second
	maxPendingPerPeer    = 16
	maxPendingRecipients = 4096

	// maxSignalPayload caps the size of one relayed signal payload (NAT
	// candidates are a few hundred bytes; 64 KiB is a generous ceiling).
	// Held signals are a store-and-forward buffer, and this cap bounds its
	// worst-case memory instead of relying on the gRPC message limit.
	maxSignalPayload = 64 << 10 // 64 KiB
)

type pendingSignal struct {
	msg signalMsg
	at  time.Time
}

// Bus is an in-memory fanout bus for PeerEvents and peer-to-peer signals.
// Each Watch subscriber gets its own channel; signals are delivered directly
// to the target peer's subscriber(s), or held briefly (memory only) until the
// recipient subscribes.
type Bus struct {
	mu          sync.RWMutex
	subscribers map[string][]chan *coordv1.PeerEvent // key: networkID
	signals     map[string][]chan signalMsg          // key: peerID (recipient)
	policies    map[string][]chan struct{}           // key: networkID
	pending     map[string][]pendingSignal           // key: peerID (recipient, not subscribed yet)
	now         func() time.Time
}

// NewBus creates an empty Bus.
func NewBus() *Bus {
	return &Bus{
		subscribers: make(map[string][]chan *coordv1.PeerEvent),
		signals:     make(map[string][]chan signalMsg),
		policies:    make(map[string][]chan struct{}),
		pending:     make(map[string][]pendingSignal),
		now:         time.Now,
	}
}

// Subscribe returns a channel that receives PeerEvents for networkID.
// Call Unsubscribe with the same channel when done.
func (b *Bus) Subscribe(networkID string) <-chan *coordv1.PeerEvent {
	ch := make(chan *coordv1.PeerEvent, 64)
	b.mu.Lock()
	b.subscribers[networkID] = append(b.subscribers[networkID], ch)
	b.mu.Unlock()
	return ch
}

// Unsubscribe removes and closes a subscriber channel.
func (b *Bus) Unsubscribe(networkID string, ch <-chan *coordv1.PeerEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	subs := b.subscribers[networkID]
	for i, s := range subs {
		if s == ch {
			b.subscribers[networkID] = append(subs[:i], subs[i+1:]...)
			close(s)
			return
		}
	}
}

// Publish sends an event to all Watch subscribers in the network.
// Non-blocking: drops if subscriber channel is full.
func (b *Bus) Publish(networkID string, ev *coordv1.PeerEvent) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	subs := b.subscribers[networkID]
	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// SubscribePolicy returns a channel that is signalled when networkID's policy
// changes. It holds one pending notice, so unlike a peer event a change cannot
// be dropped: the reader then fetches whatever is current.
func (b *Bus) SubscribePolicy(networkID string) chan struct{} {
	ch := make(chan struct{}, 1)
	b.mu.Lock()
	b.policies[networkID] = append(b.policies[networkID], ch)
	b.mu.Unlock()
	return ch
}

// UnsubscribePolicy removes a policy channel.
func (b *Bus) UnsubscribePolicy(networkID string, ch chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	subs := b.policies[networkID]
	for i, s := range subs {
		if s == ch {
			b.policies[networkID] = append(subs[:i], subs[i+1:]...)
			break
		}
	}
	if len(b.policies[networkID]) == 0 {
		delete(b.policies, networkID)
	}
}

// NotifyPolicy tells networkID's watchers that its policy changed.
func (b *Bus) NotifyPolicy(networkID string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ch := range b.policies[networkID] {
		select {
		case ch <- struct{}{}:
		default: // a notice is already pending
		}
	}
}

// SubscribeSignals returns a channel that receives signals addressed to peerID.
// Signals held for peerID while it had no subscriber are delivered first.
func (b *Bus) SubscribeSignals(peerID string) <-chan signalMsg {
	ch := make(chan signalMsg, 64)
	b.mu.Lock()
	held := b.pending[peerID]
	delete(b.pending, peerID)
	cutoff := b.now().Add(-pendingSignalTTL)
	// Fill the channel before publishing it: once it is in b.signals,
	// concurrent SendSignal calls can fill its buffer, and a send here would
	// then block forever. Until then nobody else holds ch, so these sends
	// cannot block: len(held) <= maxPendingPerPeer < cap(ch).
	for _, p := range held {
		if p.at.After(cutoff) {
			ch <- p.msg
		}
	}
	b.signals[peerID] = append(b.signals[peerID], ch)
	b.mu.Unlock()
	return ch
}

// UnsubscribeSignals removes and closes a signal channel.
func (b *Bus) UnsubscribeSignals(peerID string, ch <-chan signalMsg) {
	b.mu.Lock()
	defer b.mu.Unlock()
	sigs := b.signals[peerID]
	for i, s := range sigs {
		if s == ch {
			b.signals[peerID] = append(sigs[:i], sigs[i+1:]...)
			close(s)
			return
		}
	}
}

// SendSignal delivers a signal to all subscribers for toPeerID.
// Non-blocking: drops if channel full.
//
// If toPeerID has no subscriber and hold is true (the caller checked that the
// recipient is a registered peer), the signal is kept in memory for up to
// pendingSignalTTL and delivered when the recipient subscribes. Otherwise it
// is dropped, as before.
func (b *Bus) SendSignal(from, to string, payload []byte, hold bool) {
	msg := signalMsg{FromPeerID: from, ToPeerID: to, Payload: payload}
	b.mu.RLock()
	sigs := b.signals[to]
	if len(sigs) == 0 {
		b.mu.RUnlock()
		if hold {
			b.mu.Lock()
			// Re-check subscribers after upgrading to write lock.
			// A subscriber may have appeared between RUnlock and Lock.
			sigs = b.signals[to]
			if len(sigs) == 0 {
				b.holdLocked(msg)
			} else {
				for _, ch := range sigs {
					select {
					case ch <- msg:
					default:
					}
				}
			}
			b.mu.Unlock()
		}
		return
	}
	for _, ch := range sigs {
		select {
		case ch <- msg:
		default:
		}
	}
	b.mu.RUnlock()
}

// holdLocked queues msg for a recipient that is not subscribed. b.mu must be held.
func (b *Bus) holdLocked(msg signalMsg) {
	now := b.now()
	cutoff := now.Add(-pendingSignalTTL)
	if _, ok := b.pending[msg.ToPeerID]; !ok && len(b.pending) >= maxPendingRecipients {
		// Make room: forget recipients whose signals all expired. Each held
		// slice is time-ordered (holdLocked appends, newest last), so if the
		// newest signal expired they all have.
		for id, held := range b.pending {
			if len(held) == 0 || !held[len(held)-1].at.After(cutoff) {
				delete(b.pending, id)
			}
		}
		if len(b.pending) >= maxPendingRecipients {
			return
		}
	}
	held := b.pending[msg.ToPeerID][:0:0]
	for _, p := range b.pending[msg.ToPeerID] {
		if p.at.After(cutoff) {
			held = append(held, p)
		}
	}
	held = append(held, pendingSignal{msg: msg, at: now})
	if len(held) > maxPendingPerPeer {
		held = held[len(held)-maxPendingPerPeer:]
	}
	b.pending[msg.ToPeerID] = held
}

// DropPendingSignals forgets signals held for peerID (e.g. when it leaves).
func (b *Bus) DropPendingSignals(peerID string) {
	b.mu.Lock()
	delete(b.pending, peerID)
	b.mu.Unlock()
}
