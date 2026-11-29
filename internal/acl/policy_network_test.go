// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package acl

import (
	"crypto/ed25519"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	netOne = "11111111111111111111111111111111"
	netTwo = "22222222222222222222222222222222"
)

func networkPolicy(version int, networkID string) string {
	src := "version = " + strconv.Itoa(version) + "\n"
	if networkID != "" {
		src += "network_id = \"" + networkID + "\"\n"
	}
	return src + "default = \"deny\"\n[peers]\nx = \"ed25519:" + strings.Repeat("ab", 32) + "\"\n"
}

// rawEnvelope signs payload as it is, as a tool other than SignPolicy could.
func rawEnvelope(payload string, key ed25519.PrivateKey) []byte {
	signed := make([]byte, 9+len(payload))
	binary.BigEndian.PutUint32(signed[0:4], networkPolicyMagic)
	signed[4] = networkPolicyFormatVer
	binary.BigEndian.PutUint32(signed[5:9], uint32(len(payload)))
	copy(signed[9:], payload)
	out := append(append([]byte{}, signed...), key.Public().(ed25519.PublicKey)...)
	return append(out, ed25519.Sign(key, signed)...)
}

func TestNetworkPolicy_MustNameANetwork(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[[32]byte]struct{}{[32]byte(pub): {}}

	if _, err := SignPolicy(networkPolicy(1, ""), key); err == nil {
		t.Error("signed a network policy that names no network")
	}
	if _, err := ParseNetworkPolicyEnvelope(rawEnvelope(networkPolicy(1, ""), key), keys); err == nil {
		t.Error("accepted a signed policy that names no network")
	}
	for _, bad := range []string{"net", strings.Repeat("g", 32), strings.Repeat("1", 30)} {
		if _, _, err := ParsePolicy(networkPolicy(1, bad)); err == nil {
			t.Errorf("accepted network_id %q", bad)
		}
	}
	// A local policy needs none.
	if _, _, err := ParsePolicy(networkPolicy(1, "")); err != nil {
		t.Errorf("local policy without network_id: %v", err)
	}
	env, err := SignPolicy(networkPolicy(1, strings.ToUpper(strings.Repeat("ab", 16))), key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseNetworkPolicyEnvelope(env, keys)
	if err != nil || parsed.Policy.CheckNetwork(strings.Repeat("ab", 16)) != nil {
		t.Errorf("network ID should compare ignoring case: %v", err)
	}
}

// One admin key may sign for several networks. A node must apply only its own
// network's policies, wherever they come from.
func TestNetworkPolicy_OtherNetworkRefused(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[[32]byte]struct{}{[32]byte(pub): {}}
	sign := func(version int, networkID string) []byte {
		t.Helper()
		env, err := SignPolicy(networkPolicy(version, networkID), key)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	dir := t.TempDir()
	identity := filepath.Join(dir, "id.json")
	file := filepath.Join(dir, "policy.signed")
	if err := os.WriteFile(file, sign(9, netTwo), 0o600); err != nil {
		t.Fatal(err)
	}

	var swap PolicySwap
	l := NewNetworkPolicyLoader(file, identity, keys, netOne, &swap)
	if applied, err := l.StoreEnvelope(sign(9, netTwo)); err == nil || applied {
		t.Errorf("from the coordinator: applied=%v err=%v, want refusal", applied, err)
	}
	if _, _, err := LoadNetworkPolicy(file, identity, keys, netOne); err == nil {
		t.Error("from a file: accepted")
	}
	if err := l.Load(); err != nil {
		t.Fatal(err)
	}
	if swap.Load() != nil || l.Current() != nil {
		t.Fatal("another network's policy is enforced")
	}
	// It must not have raised the version this node expects.
	if applied, err := l.StoreEnvelope(sign(2, netOne)); err != nil || !applied {
		t.Fatalf("own policy v2: applied=%v err=%v", applied, err)
	}

	// The node moves to the other network: its stored policy is not for it,
	// and its higher or lower version does not matter there.
	var swap2 PolicySwap
	moved := NewNetworkPolicyLoader("", identity, keys, netTwo, &swap2)
	if err := moved.LoadStoredPolicy(); err != nil {
		t.Fatal(err)
	}
	if swap2.Load() != nil {
		t.Fatal("stored policy of the old network is enforced")
	}
	if applied, err := moved.StoreEnvelope(sign(1, netTwo)); err != nil || !applied {
		t.Fatalf("new network's v1: applied=%v err=%v", applied, err)
	}
}
