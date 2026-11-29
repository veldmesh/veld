// Copyright (c) 2026 Veld Authors.
// SPDX-License-Identifier: MIT
package acl

import "testing"

// A node with pinned admin keys must not run unrestricted while it has no
// network policy, whatever its local policy allows.
func TestCombinedPolicy_RequireNetworkPolicy(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	allowAll := (&Policy{Version: 1, Default: DefaultAllow}).Compile()
	denyAll := (&Policy{Version: 1, Default: DefaultDeny}).Compile()
	for name, local := range map[string]*CompiledPolicy{"no local policy": nil, "local allows all": allowAll} {
		localSwap, netSwap := &PolicySwap{}, &PolicySwap{}
		localSwap.Store(local)
		loader := NewLocalPolicyLoader("", a, nil, localSwap, netSwap)
		loader.RequireNetworkPolicy()
		decider := loader.CombinedPolicy()
		enforcer := decider.(interface{ Enforcing() bool })
		want := func(stage string, action Action) {
			t.Helper()
			if got := decider.Decide(a, b, ProtoTCP, 22).Action; got != action {
				t.Errorf("%s, %s: action %v, want %v", name, stage, got, action)
			}
			if !enforcer.Enforcing() {
				t.Errorf("%s, %s: not enforcing", name, stage)
			}
		}
		want("before a network policy", ActionDeny)
		netSwap.Store(allowAll)
		want("with a network policy", ActionAllow)
		netSwap.Store(denyAll)
		want("with a denying network policy", ActionDeny)
		netSwap.Store(nil)
		want("after losing it", ActionDeny)
	}
}

func TestCombinedPolicy_NoRequirementStaysOpen(t *testing.T) {
	loader := NewLocalPolicyLoader("", [32]byte{1}, nil, &PolicySwap{}, &PolicySwap{})
	decider := loader.CombinedPolicy()
	if decider.Decide([32]byte{1}, [32]byte{2}, ProtoTCP, 22).Action != ActionAllow {
		t.Error("without admin keys or a policy, traffic must pass")
	}
	if decider.(interface{ Enforcing() bool }).Enforcing() {
		t.Error("without admin keys or a policy, nothing is enforced")
	}
}
