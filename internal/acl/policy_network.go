// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package acl

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// A signed network policy names the network it is for. Without that, a policy
// signed for one network would be accepted on any other that pins the same
// admin key, and whoever serves policies could swap them.

// normalizeNetworkID returns the lowercase form of a network ID, which is
// 16 bytes written as 32 hex characters. Empty is allowed: local policy files
// need no network ID.
func normalizeNetworkID(id string) (string, error) {
	if id == "" {
		return "", nil
	}
	if b, err := hex.DecodeString(id); err != nil || len(b) != 16 {
		return "", fmt.Errorf("network_id must be 32 hex characters, got %q", id)
	}
	return strings.ToLower(id), nil
}

// errPolicyHasNoNetwork is returned for a signed policy without network_id.
var errPolicyHasNoNetwork = errors.New(`a signed network policy needs network_id = "<32 hex characters>", the network it is for`)

// CheckNetwork reports whether the policy is for the given network.
func (p *Policy) CheckNetwork(networkID string) error {
	if p.NetworkID == "" {
		return errPolicyHasNoNetwork
	}
	if !strings.EqualFold(p.NetworkID, networkID) {
		return fmt.Errorf("policy is for network %s, this node is in network %s", p.NetworkID, networkID)
	}
	return nil
}
