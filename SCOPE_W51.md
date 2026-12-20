# Scope: Default-Deny Peer ACLs (W51 Card 1)

## 1. Default-deny Example Policy File

The following is an example local policy file that sets default-deny as the default action:

```toml
version = 1
default = "deny"

[peers]
alice = "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
bob   = "ed25519:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
carol = "ed25519:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="

[tags]
admins = ["alice", "bob"]
servers = ["carol"]

[[rule]]
from = "alice"
to   = "bob"
ports = ["tcp/22", "tcp/8000-8099"]

[[rule]]
from = "tag:admins"
to   = "tag:servers"
ports = ["tcp/443", "udp/53"]

[[rule]]
from = "*"
to   = "carol"
ports = ["icmp"]

[outbound_only]
peers = ["carol"]
```

**Key aspects:**
- `default = "deny"` sets the default-deny policy (line 3)
- Without any matching rule, all traffic is denied
- Rules still apply first-match-wins semantics before the default
- `outbound_only` peers cannot receive inbound connections even if a rule allows them
- This is a **local policy file** (placed next to the daemon config or at a custom path)

## 2. Docs: How a User Turns Default-Deny On

### Via CLI

Users enable default-deny by setting `default = "deny"` in their local policy TOML file:

```bash
$ cat > policy.toml << 'EOF'
version = 1
default = "deny"
# ... peers and rules ...
EOF
```

Then place the file where the daemon can find it (next to `identity.toml` or via `--config`):

```bash
$ cp policy.toml ~/.config/veld/policy.toml
$ veld up
```

### Via Config

The daemon's config file can also specify the local policy path:

```toml
[daemon.policy]
local_file = "/etc/veld/policy.toml"
```

When the file contains `default = "deny"`, the daemon loads it with `DefaultDeny` and all unmatched packets are dropped.

### Effect on Existing Peers

When default-deny is enabled on a running daemon:

- **New connections**: Any packet that does not match an explicit rule is denied. The peer sees VPN traffic as blocked.
- **Existing connections**: Established flows continue working (idle TCP tracked 24h, UDP 60s, ICMP 30s) but cannot be re-established if torn down. If a policy reload (SIGHUP) occurs, existing flows are re-checked against the new policy — revoked rules cause immediate drop.
- **Drop counters**: Per-peer and per-rule counters increment for denied packets. Rate-limited logging reports first drop per flow, then summaries every 10s.
- **No automatic peer removal**: Peers are not removed from the mesh; only their connectivity is governed by the policy.

### What the User Sees

```bash
$ veld policy status
Local Policy:
  Path: /etc/veld/policy.toml
  Hash: sha256:...
  Version: 1
  Default: deny
  Rules: 3

Network Policy:
  Version: 2
  Default: allow  (if no network policy overrides)

Drop Counters:
  By Peer: (various counts for denied flows)
```

## 3. Opt-In Enable Path

### Flag/Setting

Default-deny is **opt-in** — it is not the default. The user must explicitly set `default = "deny"` in their policy file. There is no separate flag; the setting is within the TOML policy itself.

### Mesh with No Policy Yet

When a daemon starts with **no local policy file** (`PolicyPath` empty or file absent):

- `LocalPolicyLoader.Load()` returns `nil` (defer to network policy per `loader.go:68-73`)
- `dynamicCombinedPolicy.Decide()` falls through to network policy
- If no network policy is loaded either: **all traffic is allowed** (pre-ACL behavior, as documented in `ACL.md` "Failure Modes" — "No local policy file / No network policy, no admin_keys = allow all")
- If network policy is loaded: traffic is filtered per network policy

When a daemon starts **with a local policy file** containing `default = "deny"`:

- The local policy is loaded and enforced immediately (loaded before tunnel comes up per `ACL.md`)
- `CompiledPolicy.Decide()` returns `ActionDeny` for any packet not matching a rule (compile.go:223-226)
- This takes effect from daemon start, no restart required

### Opt-In Path Summary

| State | Default Action | Behavior |
|-------|---------------|----------|
| No local policy, no network policy | allow | All VPN traffic passes (pre-ACL) |
| No local policy, network policy loaded | network default | Filtered by network policy |
| Local policy with `default = "allow"` | allow | Permissive; only matched rules restrict |
| Local policy with `default = "deny"` | **deny** | **Default-deny; only matched rules allow** |

## 4. Size Estimate & Files Touched

| Category | Estimate |
|----------|----------|
| **Lines added** | ~25 (policy example + docs) |
| **Files created** | 1 (SCOPE_W51.md — scope document only) |
| **Files modified** | 0 (no code changes; scope is documentation only) |
| **Test coverage** | Existing `internal/acl/` tests cover `DefaultAction` parsing and policy compilation; no new tests needed for scope |
| **Risk of locking users out** | **Low risk**. Default-deny is opt-in. Users who do not set `default = "deny"` continue with `default = "allow"` (existing behavior). The policy validator requires `default` to be set, so an absent `default` field causes a parse error — the daemon already refuses to start on invalid policy (ACL.md: "Invalid/unparseable file = daemon refuses to start"). Users must explicitly opt in. |

## 5. Risks & Mitigations

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| User sets `default = "deny"` and loses all connectivity (no rules allow any peer) | Medium | High | Users should always include at least one allow rule; the policy `check` command can validate before deploying |
| Existing deployment relies on `default = "allow"` and forgets to update docs | Low | Medium | Documentation clearly marks default-deny as opt-in; no automatic migration |
| Coordinator mode: network policy default is `allow`; local default-deny combines AND-like | Low | Medium | `dynamicCombinedPolicy.Decide()` requires both local AND network to allow; local `deny` blocks even if network allows (fail-closed) |
| Policy file permissions: default-deny on a group-writable file would be rejected by loader | High (enforced) | Low | Loader validates permissions (loader.go:83-97); daemon refuses start on invalid perms — same as any policy |

## 6. Checks Against Code

- `internal/acl/policy.go:24-33` — `DefaultAction` type with `DefaultAllow`/`DefaultDeny` iota constants
- `internal/acl/policy.go:38-49` — `ParseDefaultAction` parses "allow"/"deny"
- `internal/acl/policy.go:127-145` — `validateAndCompile` requires `r.Default != ""` (validates default is set)
- `internal/acl/compile.go:136-140` — `CompiledPolicy.DefaultAction()` returns "deny"/"allow" based on policy default
- `internal/acl/compile.go:223-226` — `Decide()` returns `cp.defaultAction` (ActionDeny) when no rule matches
- `internal/acl/loader.go:68-73` — No local policy = defer to network (returns nil, allowing network to take over)
- `internal/acl/loader.go:118-130` — `dynamicCombinedPolicy.Decide()`: no local + no network = allow all; no local + network = defer to network
- `cmd/veld/main.go` — `policyCmd` subcommands exist (check, test, status, keygen, sign, push, reload)
- `docs/ACL.md` — Documents operating modes, two-layer enforcement, failure modes, daemon configuration
- `pkg/veldnet/options.go:37` — `PolicyPath` config option; empty = no local policy (defer to network)

All claims cite specific file:line references.