# EXT-01C.2 — Read-only planning and deployment lock

**2026-11-29 · candidate.** Manager #1 baseline `179e93d73674c15e9e04d8242d0ccab17cd86630`; exact Core [#27](https://github.com/OpenRGD/openrgd/pull/27) `279cbdf187c7711d0d6843aef8eb7a225bda14b7`. Registry #8 and Console pins unchanged. Core owns shared module-planning schemas, wire checks and deterministic graph order; Manager owns the discovery/closure implementation. No copied contract schema, no new registry, no robot-specific assumption.

## Consumer API

Use the existing pinned upstream checkouts and preview dependencies plus Core contracts/module-planning/v0.1.0 on PYTHONPATH. Existing CLI and Console envelope unchanged. Common discovery has two separate entry paths:

- `discover_legacy(LegacyReader(prefix))`: exact legacy descriptor and local integrity status mapped into Core discovery shape. Legacy source commitment hashes the deterministic encoding of the existing reader envelope (not signed bytes). No fabricated roles, dependencies, artifact or preview trust. Unsupported legacy identity/version fails explicitly; no automatic normalization.
- `open_planning_session(**refresh_inputs)`: calls the byte-exact TUF consumer through refresh_preview. Same explicit catalog_id, ledger_id, target bytes, private cache, bootstrap/prior, metadata URL and caller-owned fetcher inputs. Session represents one authenticated as-of snapshot. Retain `session.retained_bytes` immediately after refresh, before planning, even if a plan fails. No fallback to an old session after failed refresh. The direct API leaves persistence to the caller. The [standalone service](MOD-DIST-01C.1.md) provides atomic persistence and explicit offline recovery.

```python
from rgd_module_manager.planning import open_planning_session

# All inputs come from the trusted local operator and refreshed catalog transport.
session = open_planning_session(**refresh_inputs)
retained = session.retained_bytes  # persist using reviewed external storage
discovery = session.discover()
item = session.status(module_id, module_version)
lock_raw = session.plan(
    host_raw=host_context_bytes,
    policy_raw=planning_policy_bytes,
    request_raw=plan_request_bytes,
)
# Before reusing a lock, open a new authenticated session using retained bytes
# and current metadata, then recompute against exact input bytes.
check = fresh_session.verify_lock(
    lock_raw, host_raw=host_context_bytes,
    policy_raw=planning_policy_bytes, request_raw=plan_request_bytes,
)
```

Trusted in-process Python API; a session/view constructor is not an unforgeable capability. Only consume results of the actual authenticated refresh path. Host and planning policy are independently provisioned local inputs, not authenticated just because they are hashed. No new CLI plan command, transport or service in this wave; no install API. Unknown local states for preview are not absent. Legacy ready is local integrity only. Both discovery paths use shared exact release keys and wire validation, not a combined resolution catalog.

## Resolution

Traverse complete exact transitive closure from a single refreshed preview. Explicit allowlist for every root/dependency and scoped host/catalog/ledger policy. No latest or ranges, no silent downgrade/substitution, no cross-catalog or legacy fallback. One version per module ID within a plan; separate disconnected plans may differ. Missing, withdrawn/revoked, denied, conflict, cycle, unsupported declared tag and resource bound all fail with fixed diagnostics; no partial lock. Lexical topological order (dependencies first, tie-break by exact key) reused from shared Core wire contract. Raw catalog bytes, policy, host and request committed by SHA-256; immutable admission and state receipt plus exact artifact selectors and dependency edges. Validate result with Core. Same exact inputs produce byte-identical lock and external digest. Different bytes, including semantically equivalent whitespace, require new lock. No time/randomness or filesystem writes by discovery projection or resolver (TUF refresh updates its private cache). Verify by exact recomputation, not a shaped lock or hash alone. A newer authenticated snapshot, even with unrelated changes, invalidates an older lock by design.

Only the restricted pure Python wheel review profile and declared py3-none-any/Python 3 match are supported. No inference of full host compatibility, installed package state, wheel Requires-Python/Requires-Dist resolution, binary integrity, physical binding or installability. All output authority flags false. Production admission, rollback-resistant storage, actual dependency packages/host checks and installer transaction remain separate. EXT-01C.3 may extract legacy installer behind independent explicit policy; do not install preview locks.

## Tests

Existing exact extraction and Console parity suite unchanged. New tests use multi-entry synthetic catalog records signed by ephemeral real TUF roles to exercise graph semantics, plus actual provenance-reviewed wheel/ledger path already used by Registry #8. Synthetic graph entries are not actual independently built/published modules. Independent consumer import path excludes producer and Registry implementation. No actual host/robot access, installation, deployment or changes to prior contracts.
