# EXT-01C.3 — Installation Engine (legacy adapter candidate)

**2026-11-29 · Linux local transaction, non-actuating, not deployed.** Stacked on Manager #2 exact `da33492ca7aa923bea5400c1ed7ddbc58ebeacb3`. Existing Core planning pin, Registry #8 and Console pins unchanged. No change to Core or Registry contracts, no new catalog, and no installability for authenticated preview locks.

## Extraction

Recover the exact ten functions from `rgd_registry/core.py` at Registry main `0268b3748042d04fd3561553616388368881e04a` (blob `20f8595d6326e3630ea1b6a5fccf0372aa0d9d1e`): identity/path, read, digest, source tree fingerprint, subprocess, exact Git fetch, manifest/Cargo validation, host and metadata. Preserve the legacy status verifier body with explicit descriptor/path. CI compares the extracted function bodies against the upstream source and exercises the old reader on new installations and vice versa. The Registry remains the only legacy descriptor source; its install orchestration is not called by this engine. Original code remains until cutover; no permanent second installer intended. No CAL-specific identity in the engine.

## Operation boundary

The existing DeploymentLock is **preview-only**. Do not convert it into an installation plan. This first installation adapter operates only on a trusted exact v0.1 legacy descriptor, with its current limited non-actuating safety/permission fields. The private local maintainer supplies a policy with exact allowed release keys, descriptor digest, allowed source_only/build modes and prefix commitment; build scripts require a separate explicit policy boolean. Policy/request are strict bounded JSON records, candidate local interface only, not an authenticated Core contract or a remote authorization mechanism. The caller owns policy trust and reviewed pinned backend. No implicit network acquisition or default installation root. Prefix must already exist, absolute, symlink-free and operator-owned/non-other-writable; Linux unprivileged process. No root, device access, arbitrary user command, launch/activation, auto-upgrade or install CLI/API. The existing read-only CLI/preview remain unchanged.

```python
from rgd_module_manager.installation import InstallationEngine, approval_phrase
engine = InstallationEngine(private_absolute_prefix)
plan_raw = engine.prepare(policy_raw=trusted_policy_bytes, request_raw=request_bytes)
# An authorized local operator reviews the plan and explicitly supplies the
# exact INSTALL <id>@<version> <mode> sha256:<plan_digest> confirmation.
receipt = engine.apply(plan_raw=plan_raw, policy_raw=trusted_policy_bytes,
                       request_raw=request_bytes, confirmation=operator_confirmation)
```

`prepare` is read-only and recomputes exact selected descriptor, host and scope. `apply` recomputes before writes and under a prefix-scoped nonblocking flock, then stages in same parent filesystem. Exact request/policy/descriptor/host/prefix bindings; no floating versions, no legacy/preview fallback. The confirmation phrase is intent binding, not authentication. Use only a trusted local process, no untrusted descriptor/backend injection. Git/Cargo reuse legacy command arrays and pin checks; actual build scripts may execute arbitrary code in build environment. Run only in isolated trusted nonroot build context. No sandbox, dependency material completeness, provenance verification or hostile environment protection. Build script policy is independent of the catalog, not proof that scripts are safe. The extracted subprocess helper retains its previous inherited environment, per-command timeout and buffered outputs; hardening process-tree cancellation, environment isolation and quotas is a separate gate.

## Transaction / compatibility

Check exact source and manifest/Cargo.lock before build. Strip .git before building, reject preexisting target, verify regular output, remove target after copying and verify source tree digest unchanged. Use same source fingerprint algorithm and `modules/<id>/<version>/{source,bin,installed.json}` format as legacy. Preserve source-only semantics. Record exact local plan and receipt sidecars in stage; receipt commits installed metadata bytes and source/binary digests. Recheck stage using extracted legacy verifier. Fsync regular files/directories, atomic Linux renameat2 RENAME_NOREPLACE, fsync destination parent; no overwrite fallback. The Manager's own cooperating processes serialize by prefix; do not run legacy installer concurrently during cutover. Atomic no-replace prevents this engine from replacing even an external empty destination. Directory stability, supported local filesystem and trusted writer assumptions remain; fsync is not proof against power-loss/device faults. No rollback of external Git/Cargo cache or build script side effects. No distributed locks, package solving or install of preview releases.

Ordinary exceptions remove only own stage before commit. If killed before rename, abandoned stage may remain; new apply refuses it under lock. Stop other writers and review/recover manually; no automatic deletion of unknown stage. If killed after durable rename before acknowledgement, use engine.receipt(exact key) to recover checked local evidence. If directory sync fails after rename outcome is unknown: inspect final, do not auto-retry. Existing legacy installs without sidecars are readable as local integrity status, not converted to new receipts. Receipt is local evidence, not signing, build attestation or approval for activation. No malicious admin protection; a privileged writer could alter both source and records. Source and metadata checked at read; physical validity not inferred.

## Gates

CI: exact extraction, previous Manager + Core regressions, synthetic fetch/build fixtures on real Linux filesystem, process exit before/after commit, independent writer contention, no-clobber, source/binary/receipt checks. Separate actual pinned Calibration 0.2.0 Git/Cargo source_only and build in private CI roots, old Registry status and same passive inspect fixture. No hardware, no actual host deployment. A second real independent module, stronger build isolation, durable job journal/recovery (C.4), shared packaged contracts, production admission and Console cutover (C.5) still required. No removal of upstream installer before reviewed cutover.
