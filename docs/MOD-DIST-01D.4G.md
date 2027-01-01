# MOD-DIST-01D.4G · Authorized isolated wheel installation and recovery

**Candidate for local acceptance in a private Linux prefix.** One published
on-demand CLI release and its complete wheel closure can be installed
offline. Installation ends at `installed_inactive`. No producer script,
native extension, application, provider or module launcher is run.
Activation, remote operation and a real Cognition release remain on hold.

## Inputs and ownership

Start at [Manager #18](https://github.com/OpenRGD/rgd-module-manager/tree/d5d09ab88bfe901598a2778c261061d040669f54).
Use [D.4F](MOD-DIST-01D.4F.md) with its exact [pinned checkouts](../scripts/check_cli_distribution.sh)
and `PAIRED_CONSUMER` on the CPython 3.12 verifier. Keep the Registry writer,
producer checkout, signing keys, test fixtures and payloads off its import
paths. Only the owner provisions the prefix, catalog and physical paths.

| Input | Decision |
| --- | --- |
| [Core #92](https://github.com/OpenRGD/openrgd/tree/a6829a7341213568519210a4ebfd3ae0a0f14f02) and [Registry #18](https://github.com/OpenRGD/rgd-modules/tree/a8cca7b85eed8acd8d6aae03ed905036b11e0439) | Currently selectable publication, authenticated catalog pair and exact publication receipt. Offline freshness ends at the most recent accepted refresh and is bounded by metadata expiry. |
| [Core #93](https://github.com/OpenRGD/openrgd/tree/32fd3c2ac5d7766c9871ba10ed938806a41717f1) and [#100](https://github.com/OpenRGD/openrgd/tree/a1066436aec8e2efc3dc328261d2fb3052c77329) | One passive CLI declaration, build materials, dependency closure, RECORDs, exact native layout and publisher verification. No change to Core contracts. |
| [D.4F acquisition](../src/rgd_module_manager/acquisition.py) | Retain and recheck all bytes in Manager custody. Use the same catalog config, PlanRequest and advisory lock. No import from the inbox during installation. A saved report cannot authorize the operation. |
| [Owner review](../src/rgd_module_manager/wheel_review.py) | One private policy, one non-root local owner and explicit approval of the job and exact plan. Authorization to install has no activation effect. |
| [InstallationEngine](../src/rgd_module_manager/installation.py) and [JobJournal](../src/rgd_module_manager/jobs.py) | Existing coordinator, one active job, one SQLite journal, immutable inputs, approval proofs, installation writer, staging and atomic no-replace commit. |

Use an owner-only 0700 prefix with stable private parents on a local
filesystem supporting `renameat2(RENAME_NOREPLACE)`. Keep other writers
and service listeners off the prefix. The trust assumptions from
[Jobs & Lifecycle](JOBS_LIFECYCLE.md) apply. A privileged or hostile
same-UID writer and filesystem rollback are outside this model.

## Local contracts

Provision a regular, single-link 0600 policy in a private directory. Use
`openrgd.isolated-wheel-policy.v0.1-candidate` in `schema_version` with
exactly the following remaining fields. Use `sha256:` and 64 lowercase hex
digits. Obtain pins independently of any proposed install request.

| Fields | Required value |
| --- | --- |
| `module_id`, `module_version` | The sole root of the Core PlanRequest and sole module release in the lock. A wheel may have multiple package dependencies. |
| `prefix_sha256`, `host_id`, `operator_uid` | The output of `installation.prefix_digest`, the provisioned host and the integer UID of the unprivileged Manager owner |
| `lock_sha256`, `artifact_sha256`, `owner_policy_sha256` | Exact deployment lock bytes, approved root wheel and D.4B dependency publisher policy |
| `interpreter_sha256`, `extension_sha256` | Physical base CPython executable and sorted unique list of accepted native extension pins. Use an empty list for a pure set. |
| `not_before`, `expires_at`, `revoked`, `grants_authority` | Integer Unix seconds, inclusive start, exclusive end, both flags false. Withdrawing the policy or changing it invalidates a pending approval. |

`openrgd.isolated-wheel-plan.v0.1-candidate` binds the policy and request,
target, interpreter and its physical path digest, prefix and destination,
publication receipt, catalog timestamp, admission and verification results,
entry point, producer and runtime locks, wheel identities and expected file
inventory. The owner sees the complete review on the controlling terminal.
The answer must include the exact digest and job ID. No approval via stdin,
environment variable, Console, generic callback or saved report.

The existing EXT-01C.6 Review, proof shape, deadline and durable proof
storage are reused locally. `scope_sha256` binds the prefix,
`grant_sha256` binds the owner policy and `source_sha256` binds the lock.
The window is at most 300 seconds, bounded by the policy. Approval is
volatile and scoped to the current engine instance. The owner can revoke
it before commit. The tests simulate operator input through a private
pseudo-terminal. This records local consent only. It does not attest
physical presence, MFA, identity or a current organizational appointment.
[Manager #9](https://github.com/OpenRGD/rgd-module-manager/pull/9)
and the operational authority work retain their separate disposition.

## Explicit owner sequence

Use the trusted Python interface, with `Path` objects provisioned by
the owner. Open an existing journal. Only for a new disposable prefix,
initialize it once with `JobJournal.initialize(engine)`.

```python
from uuid import uuid4
from rgd_module_manager.installation import InstallationEngine, approval_phrase
from rgd_module_manager.jobs import JobJournal
from rgd_module_manager.wheel_review import LocalApproval
from rgd_module_manager.wheel_stage import WheelSource

source = WheelSource(config, request, lock, owner_policy, base_python)
engine = InstallationEngine.for_wheels(prefix, source)
jobs = JobJournal(engine)
jid = uuid4().hex
inputs = source.inputs()
plan = engine.prepare(**inputs)
consent = LocalApproval(engine, jid, plan_raw=plan, **inputs)
args = dict(**inputs, confirmation=approval_phrase(plan), authorize=consent)
queued = jobs.submit(job_id=jid, plan_raw=plan, **args)
```

An exact duplicate with the same approval returns the recorded status.
To stop before execution, call `consent.revoke()` and explicitly cancel the
queued job with `jobs.cancel(jid)`. Revocation alone never deletes a job.
Only a separate owner decision invokes `jobs.run(jid, **args)`. After a
restart, use the same job ID and exact inputs, regenerate and compare the
plan digest to `jobs.get(jid)["plan_sha256"]`, and obtain fresh consent for
a queued run. Never resubmit or rerun to infer the outcome of an interrupted call.

The [wheel stage](../src/rgd_module_manager/wheel_stage.py) checks D.4F
again, holds the catalog lock through the commit and compares the complete
plan under the installation lock. The private destination is
`modules/<id>/<version>/env`. Only Core's verified pure and single-extension
layouts with coincident purelib and platlib apply. Files are stored exactly
as recorded, including every dist-info RECORD. The environment uses
a minimal PEP 405 configuration, system packages disabled and one verified
absolute `bin/python` link to the pinned base. No script wrappers, pip,
build, network resolution, bytecode or activation scripts. The staged
interpreter is probed while empty. Once payloads are present all checks
use file reads. The complete inventory is bounded to 2,048 regular files
and 16 MiB including `pyvenv.cfg`. The interpreter link and both sidecars
are checked separately. No symlink traversal of producer files.

## Recovery

Reopen with `jobs = JobJournal(InstallationEngine.for_wheels(prefix))`.
`jobs.get(jid)` returns `openrgd.local-install-job.v0.2-candidate` for this
profile. `jobs.operation(jid)` returns the historical status, receipt bytes
and submission and execution proofs. `jobs.verify_installation(jid)` checks
the current tree against the committed plan and the journal receipt.
A historical success survives withdrawal, policy expiry and later disk
damage. A changed installation fails the separate integrity check.

| Evidence on explicit `jobs.reconcile(jid)` | Result |
| --- | --- |
| Queued or terminal job | Unchanged. No worker starts. |
| RUNNING, no destination or orphan | `INTERRUPTED`. A handled installation rejection with no commit yields `FAILED`. |
| Orphan, foreign destination, missing evidence in the destination or inventory mismatch | `RECOVERY_REQUIRED`. No automatic cleanup or success inference. |
| Matching plan, `openrgd.isolated-wheel-receipt.v0.1-candidate`, complete inventory and pinned interpreter after lost acknowledgement | Sync the parent and record `SUCCEEDED` without any execution. |

The journal remains at schema version 1. Its existing approval table holds
the private proofs. Earlier binaries cannot audit the new job profile.
Do not downgrade a used prefix. The legacy service exposes only its original
job modes and the Calibration ABI remains unchanged. No wire method admits
this operation. Use the local owner journal for wheel jobs.

## Acceptance

[The driver](../scripts/check_cli_distribution.sh) runs the existing acquisition
suite and [installation tests](../tests/wheel_install.py) normally and with
optimizations. A [fresh process](../tests/wheel_owner.py) has only Manager
and consumer contracts. It exercises the terminal, abrupt exits before
staging, before rename and after rename, recovery with no live catalog,
and a damaged native file. An independent metadata and archive comparison
covers every installed file. A virtual environment provides dependency
isolation only. Native execution safety and process containment are untested.

The [Foundation input](https://github.com/OpenRGD/rgd-cognition/actions/runs/52863668656/artifacts/18288185978)
at [COG #43](https://github.com/OpenRGD/rgd-cognition/tree/c0a1f4aea9db3a890079e2c3b3014c50870d33ad)
uses CPython 3.10.22 Linux x86-64, wheel SHA-256
`ee24d0b0d32dda5c3fa1a95da007abaaa03e8b12560a7a757941627706b3e742`,
seven packages and six dependency publisher attestations. All signing,
publication, terminal consent and install prefixes in these tests are
disposable. `org.example.cli@0.1.0-alpha.1` belongs to the test fixture.
[COG's decision](https://github.com/OpenRGD/rgd-cognition/issues/2#issuecomment-8291041909)
keeps Foundation and Knowledge candidate-only. A real release still needs
producer designation, trusted build evidence, reservation and D.4E approval.
