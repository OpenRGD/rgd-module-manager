# EXT-01C.6 · Authorized Operation & Approval ABI

Version **0.1.0, candidate for CONSOLE-028A.3B**. Owner acceptance in isolated Linux processes only. No operational login, production credential, deployment, release, device access or activation is admitted here.

## Baselines

| Input | Exact commit |
|---|---|
| [Manager #7](https://github.com/OpenRGD/rgd-module-manager/pull/7) read transport, unchanged | `ec27868ce1143d1398aa807586ba26e11cc67ec8` |
| [Console #33](https://github.com/OpenRGD/rgd-console/pull/33) request and [handoff](https://github.com/OpenRGD/rgd-module-manager/pull/7#issuecomment-7928724551) | `a545e61cefbc9763340ff4f19f7e0fc128aa0793` |
| Existing Console Rust client and handler | `9a3563698ac37470ecd8d50ead7cf0c88857d528` |
| Core #74 for the new acceptance run | `f658019b4c2a31b56303629ac1ae46762e68553c` |
| Core #69 for the original checks | `b06d556291883006d530590a12663059c510184e` |
| Registry local snapshot and descriptor | `0268b3748042d04fd3561553616388368881e04a` |
| Registry integrated preview tests | `5cc9c83b5b496b570124407df4a16655348eb5c6` |
| Calibration 0.2.0 Git source | `81700401e2fa6d370a86b6c1f5a48802bc5f1fc7` |

The runner compares six Core contract directories and the historical extension schemas between both Core pins. The existing Core manager-service v0.1.0 stays read-only. This additive Manager profile imports its JobStatus by URN. Register its schemas offline with Core's service_contract.REGISTRY. This is a Manager-owned candidate for joint review with Core, without any change to the canonical Core contract.

- [Machine-readable schema](../contracts/manager-install/v0.1.0/manager-install.schema.json) with closed Request, Response, Grant, Plan, Review, Proof and Receipt definitions
- [Reference validation and binding checks](../src/rgd_module_manager/operation_contract.py)
- [Authenticated server and single-request client](../src/rgd_module_manager/operation_transport.py)
- [Owner dispatcher](../src/rgd_module_manager/operations.py) and [existing journal](../src/rgd_module_manager/jobs.py)
- [Independent consumer and operator exercise](../tests/accept_install.py)

## Transport and ownership

The previous [read-only profile](EXT-01C5B2B.md) and its four methods remain unchanged. Its quiescent listener holds both writer locks. Complete the read qualification, stop that listener and verify custody before opening this profile on any common prefix. Never route a mutation through the read relay. The automated test actually uses fresh private installation roots after the read fixture. Do not copy production volumes or a running journal.

Use one private Linux loopback namespace, no published port, non-root trusted processes and a stable owner-only 0700 prefix with an existing JobJournal. Only the Manager owns that prefix. Keep the legacy installer and external writers off the mount. A single operation service holds a lifetime lock plus normal coordinator and installation locks for job transitions. No server startup initializes a database or resumes work.

Use separate role credentials and a private issuer provisioned by the lab owner. No system roots, service-to-operator delegation, headers, browser credentials, self-appointed subject or first-use trust. One TLS 1.3 connection per call, ALPN `openrgd-install/1`, one exact pinned leaf per role, one DNS SAN per leaf, appropriate serverAuth or clientAuth EKU. Separate keys and enrollment are required for each. The server verifies both client pins against its private Grant. The peer role comes only from the TLS channel.

| Process | DNS SAN | Allowed role |
|---|---|---|
| Manager | `manager.install.openrgd.invalid` | Owner of policy, state and installation |
| Console server | `console.install.openrgd.invalid` | Request, submit, explicitly run and monitor |
| Independent operator client | `operator.install.openrgd.invalid` | Review, approve, revoke and permitted recovery actions |

Each role receives a private 0700 directory with its own cert.pem and key.pem plus ca.pem. Each client pins manager.pem. Manager pins console.pem and operator.pem and alone receives grant.json and policy.json. All files are regular 0400/0600, single link, same UID as the role. Never place keys under the prefix. Stop and re-provision after any credential, grant or policy change. Check the trusted clock. A grant admits one independently configured issuer/subject pair per direct role, exact certificate DER SHA-256, one target ID, prefix SHA-256, validity interval, modes and cancel/reconcile permissions. Scopes are fixed for the session. Separate key custody and binding an actual person to a credential are owner responsibilities. The CI identities are ephemeral enrolled test clients. No assertion of live IAM, MFA or a human physically present follows from them.

Policy bytes use [the existing engine](INSTALLATION.md). Only `org.openrgd.calibration@0.2.0` with declaration `sha256:4fbab765dd05185a497433b393280525234958ecdd41f9de05113f5b1b4559a6` is eligible. Builds require both the build mode in the grant and owner policy permission for build scripts. Keep the source-only grant when builds are unnecessary. No preview, arbitrary release, caller policy, path, command, credential or plan parameter exists. [Disposable provisioning fixture](../tests/operation_lab.py) shows exact field shapes.

## Integration sequence

Use an out-of-band approved instance from the owner's startup stdout and the expected target label. No automatic adoption on reconnect. Use the same envelope for both direct callers, including capabilities. The Python entry points are:

```bash
python -m rgd_module_manager.operation_transport --identity OWNER_DIR --port PORT serve --prefix PREFIX
python -m rgd_module_manager.operation_transport --identity PEER_DIR --port PORT call < request.json
```

Inside TLS send one unsigned network-order 32-bit length followed by 1–65536 bytes of UTF-8 JSON. Expect one response with identical framing and clean TLS shutdown. I/O budget is 12 seconds per side. Neither client nor server retries. Use the schema's exact version, method, params and `grants_authority=false`. A new random 32-lowercase-hex request ID correlates each attempt. A separate stable job ID of the same format, chosen before review, identifies one intent. Verify exact request SHA-256, method, ID, target, instance, result schema and method-specific bindings before presenting data. Exit 0 means OK, 2 a typed rejection and 3 an unconfirmed channel outcome. Malformed envelopes can close without a reply.

| Method | Peer | Params and result |
|---|---|---|
| `operations.describe` | Both | Empty object. Verify the advertised peer role, permitted methods, target scope, prefix, source, grant, mode and expiry before proceeding. |
| `install.prepare` | Console | job_id, source_kind LEGACY_LOCAL, source_sha256 and request_utf8. Pass the original #33 string including its final LF. Get an owner review. No job write. |
| `install.review` | Both | job_id. Independently retrieve the current decision and exact review. |
| `install.approve` | Operator | Reference plus confirm_build_scripts. Must be true for build, false for source_only. Requires a fresh PENDING review. |
| `install.revoke` | Operator | Reference. Invalidates a pending or approved review before execution. No deletion, implicit cancel or stop. |
| `jobs.submit` | Console | Reference. Atomically records the approval proof and QUEUED job. Same exact submission returns the existing status. |
| `jobs.run` | Console | Reference. Separate explicit action on an approved queued job. RUNNING and its proof commit before staging. |
| `jobs.get` | Both | job_id. Query the actual journal and its independent outcomes. |
| `jobs.receipt` | Both | job_id and plan_sha256. Only verified historical success has a receipt. Verify its digest against jobs.get. |
| `jobs.cancel` | Operator if granted | job_id and plan_sha256. Only QUEUED can become CANCELLED. |
| `jobs.reconcile` | Operator if granted | job_id and plan_sha256. Only uncertain RUNNING or RECOVERY_REQUIRED after the worker stops. No execution. |

A reference is exactly job_id, plan_sha256 and review_sha256. The review binds a random review_id, that job, plan, target, prefix via plan, instance, scope, grant, catalog source and expiry. The scope commits both provisioned principals and the target. Digests use the existing proposal.digest and encode_proposal functions. Hash the raw original request bytes. For returned plan, review and receipt use the deterministic sorted ASCII JSON bytes with compact separators and one trailing LF. Do not hash the surrounding response or a UI projection. A digest is never a credential.

**Operator experience.** Display the owner plan, exact digest, mode, source revision, target, scope and expiry. The independent operator channel must read the same review and confirm the exact values. Keep its private key outside Console. The service may poll install.review. An approval lasts at most 300 seconds from preparation, bounded by the grant and both clocks. Owner authorization is checked again inside each transaction. Expiry or revocation before run prevents the effect. RUNNING consumes the review and is the admission boundary. Revocation cannot undo admitted work. Job and receipt reads still require an active matching grant.

## Failure and restart matrix

| Observation | Consumer action |
|---|---|
| DENIED, SCOPE_CHANGED, INSTANCE_CHANGED | Stop. Reconfirm enrollment, custody and target out of band. Never silently change backend. |
| PLAN_CHANGED, SOURCE_CHANGED, CONFLICT | Discard stale intent or query an existing job first. Never substitute newer bytes under the approved reference. |
| APPROVAL_REQUIRED, BUILD_CONSENT, REVOKED, APPROVAL_EXPIRED | No execution. A fresh review and independent explicit approval are required. |
| Missing ACK, OUTCOME_UNKNOWN, UNAVAILABLE, BUSY | Query jobs.get with the original ID. Never auto-submit, replay run or infer failure from disconnection. |
| NOT_FOUND, NOT_QUEUED, NO_RECEIPT | Refresh the exact job or review state. No receipt is implied. |
| QUEUED at restart | In-memory approvals are gone. Re-prepare the identical plan under the same ID and obtain a fresh review and approval on the new instance before explicit run. No second submit. |
| RUNNING after interruption | Check worker quiescence. Request operator reconciliation. Verified publication yields SUCCEEDED. Missing final with no orphan yields INTERRUPTED. Uncertain evidence remains RECOVERY_REQUIRED. |
| SUCCEEDED, INTERRUPTED, FAILED, CANCELLED | Terminal history. Never retry a recorded exact plan. Inspect current local integrity separately. |

The journal adds an immutable operation_approvals table transactionally on first authorized submission, keyed to existing job IDs and submit/run phases. No second queue or installer exists. Retain the journal and owner policy. Existing private local jobs cannot be adopted. Changed principal pins cannot silently take ownership of old jobs. A lost owner's credential or affected historical scope needs a separate reviewed recovery procedure.

## Worker and evidence

The existing InstallationEngine performs the transaction. Only its staging phase runs in a separate unprivileged process group with closed descriptors, temporary home, restricted environment, per-process CPU, file, memory and descriptor limits, and a 600-second supervisor deadline. Only the parent publishes the single verified directory. Calibration builds use the original locked Cargo command. No module binary is launched by this operation. The same UID and trusted source remain explicit assumptions. Process limits do not sandbox arbitrary code. Host isolation, cgroup and network policy, emergency revocation and production IAM require separate review. Never delete abandoned stages while a surviving worker may exist.

CI combines [the unchanged read channel with Console #33's real draft export](../scripts/check_console_transport.sh) and the [separate installation exercise](../scripts/check_install_operations.sh). It uses fresh prefixes for source-only, build and a deliberate process exit immediately after atomic rename. Restart first observes RUNNING, then operator reconciliation verifies the existing receipt. These are owner-side consumer tests. Console 028A.3B still owns the live review UI, independent operator integration and end-to-end browser acceptance. Preserve the existing read-only default until joint review. No enable, start, probe, physical operation or production rollout follows from this contract.
