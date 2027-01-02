# MOD-DIST-01D.4H · Authorized on-demand CLI execution and runtime containment

**Local candidate for one deterministic `status` invocation.** Start with
[Manager #19](https://github.com/OpenRGD/rgd-module-manager/tree/c1763ec7cd829773aa05494249cb783a93f80deb)
and a successful [D.4G installation](MOD-DIST-01D.4G.md). The existing
Lifecycle supervisor owns the operation. The install receipt remains
`installed_inactive`. This profile adds no service, wire operation,
custom command, provider, activation, restart or hardware permission.

## Owner decision

A trusted unprivileged Manager owner provisions a separate private, single-link
0600 JSON file in a 0700 directory. Keep the owner inputs, host tools,
interpreter and prefix stable. Use exactly these fields.

| Field | Requirement |
| --- | --- |
| `schema_version` | `openrgd.local-cli-execution-policy.v0.1-candidate` |
| `operator_uid` | Positive integer effective UID of the local owner |
| `job_id`, `receipt_sha256` | Exact successful wheel job and digest of its journal receipt |
| `prefix_sha256` | Output of `installation.prefix_digest(prefix)` |
| `argv` | Exactly `["status"]`. The command name and Python entry point come solely from the admitted installed release. |
| `expected_stdout_sha256` | Owner-approved digest of the complete expected JSON response, including whitespace and final newline. Obtain independently before the review. |
| `not_before`, `expires_at` | Integer Unix seconds, inclusive start and exclusive end |
| `revoked`, `grants_authority` | Both false |

All digests use `sha256:` and 64 lowercase hex digits. The policy limits
eligibility. Each execution also requires a fresh decision on the controlling
terminal. The installation approval, a saved plan, a successful prior result
or a Console request cannot supply that decision. The owner can decline the
prompt or withdraw the execution file. The supervisor checks for changes
before dispatch, during execution and before returning a successful result.
These checks observe local state. A catalog withdrawal takes effect at the
accepted refresh, subject to the existing signed metadata expiry.

Use the same pinned consumer imports, provisioned `WheelSource` and
`JobJournal` as D.4G. Keep the installed producer off the Manager import path.

```python
from proposal import parse
from rgd_module_manager.lifecycle import Lifecycle

life = Lifecycle(jobs)
plan = life.prepare_cli(jid, policy=execution_policy_path)
run_id = parse(plan)["run_id"]  # Keep for explicit status and recovery.
# After reviewing the exact operation, request one terminal decision.
result, response = life.run_cli(plan)
```

`openrgd.local-cli-execution-plan.v0.1-candidate` binds the job, install plan
and receipt, exact release and publication receipt, current authenticated
catalog pair, host, target, interpreter, native pins, inventory, entry point,
arguments, policy digest, expected response, wrapper and worker digests,
limits, owner, Manager instance, random run ID and expiry. The terminal
requires `RUN <run_id> <sha256 of exact plan bytes>` within the shorter of
300 seconds and the remaining policy lifetime. The review is consumed on
attempt. A restart loses it. The tests drive a private pseudo-terminal and
make no assertion of human presence, MFA or organizational authority.
[Operational admission](https://github.com/OpenRGD/rgd-module-manager/pull/9)
and any remote use remain separate decisions.

## Containment and trust boundary

The [supervisor](../src/rgd_module_manager/cli_sandbox.py) and
[bootstrap](../src/rgd_module_manager/_cli_worker.py) require a provisioned,
unprivileged Linux x86-64 host with pidfds, non-setuid `/usr/bin/bwrap`,
user, mount, IPC, PID and UTS namespaces, libseccomp and the selected
system libraries. The qualified target is CPython 3.10.22. Missing support
fails closed. Never elevate the payload or disable host protections.

The [host check](../tests/cli_host.py) first boots an empty payload and
expects refusal at EOF. On disposable Ubuntu 24.04 GitHub runners only,
[the test setup](../.github/cli-test-host.sh) adds the distribution's
[application-specific user namespace permission](https://documentation.ubuntu.com/release-notes/24.04/)
for the packaged `/usr/bin/bwrap` when required. It removes the temporary
profile on step exit. There is no system-wide sysctl change. The Manager
and local driver never install tools or configure host security.

- The Manager reopens the authenticated catalog under its lock, reselects
  the publication against the original request and lock, and verifies the
  actual installed files, interpreter and receipt. It repeats integrity
  checks before releasing the worker and after a clean exit.
- Only the selected read-only payload, worker, interpreter, standard library
  and named libraries are mounted. Base site-packages is hidden. No host
  home, journal, catalog, devices, procfs or writable workspace is provided.
  The interpreter starts isolated without site initialization or bytecode
  writes. The payload sees an empty environment and EOF on stdin.
- Before importing the installed entry point, the worker sets hard limits,
  loads a default-deny syscall filter and checks a denied syscall. Networking
  is blocked at syscall level, including Unix sockets. This profile does
  not depend on a separate network namespace. The filter excludes process
  creation, exec and filesystem changes. The worker receives one internal
  release byte only after the Manager commits the dispatch event.
- The wall deadline is 8 seconds, CPU limit 3 seconds, address space 384 MiB,
  open files 64. File growth and core dumps are disabled. The supervisor
  terminates its own wrapper on timeout, observed revocation, excess output
  or stderr. Success requires exit zero and at most 16 KiB of stdout matching
  the approved digest and parsing as a JSON object. Only this verified
  response is returned. Neither raw stream is stored in the journal.

This scope trusts the local Manager, same-UID owner, kernel, host libraries,
Python distribution and stable private filesystem. It does not qualify
arbitrary hostile native binaries, a compromised host, shared tenancy or
rollback resistance. An exact status response establishes neither health
nor physical identity. No generic launcher or policy override is exposed
through the service.

## Durable evidence and explicit recovery

`life.cli_status(run_id)` returns `openrgd.local-cli-execution-result.v0.1-candidate`
with the phase, job, receipt and plan digests, approval time, event sequence
and bounded outcome. Successful outcomes keep the response digest and length.
A historical read needs only the original prefix and journal. To resolve an
interruption, reopen `Lifecycle(JobJournal(InstallationEngine.for_wheels(prefix)))`
as the owner and call `reconcile_cli(run_id)`. Never infer an exit from a PID.

| Last durable lifecycle event | Owner action after a restart |
| --- | --- |
| No intent | There is no accepted run to replay. Prepare a new review if needed. |
| `CLI_INTENT` | Record `NOT_DISPATCHED` once the coordinator is free. |
| `CLI_DISPATCH` | Record `OUTCOME_UNKNOWN` even if the worker might have finished. |
| `CLI_TERMINAL` | Return the existing outcome unchanged. |

The same coordinator lock passes to the namespace supervisor. A busy
coordinator prevents reconciliation. An unresolved intent blocks further
starts. All events use the existing append-only lifecycle stream in the
Manager journal. No second database or schema migration. Older lifecycle
readers cannot interpret these new events. Keep the prefix on this version.

## Acceptance and release boundary

[The CI driver](../scripts/check_cli_distribution.sh) retains the D.4F and
D.4G pins and adds [runtime tests](../tests/cli_runtime.py) with and without
Python optimization. A [fresh owner process](../tests/cli_owner.py) runs the
installed Foundation entry point under the disposable `org.example.cli@0.1.0-alpha.1`
publication. The independent [COG #43 artifact](https://github.com/OpenRGD/rgd-cognition/actions/runs/52863668656/artifacts/18288185978)
at [c0a1f4a](https://github.com/OpenRGD/rgd-cognition/tree/c0a1f4aea9db3a890079e2c3b3014c50870d33ad)
provides the reference `local-status.json`. The exact 463 bytes have digest
`sha256:cfbaa3e341211abd6732e4f56ea7e28e8edeee3b308e7735bc9536c6bc5e3800`.
The expected mode is local read-only, identity unbound, no profile,
provider, answer or actuation. The test target and digest stay in the tests.

[COG's release disposition](https://github.com/OpenRGD/rgd-cognition/pull/43#issuecomment-8291041327)
still applies. [COG #44](https://github.com/OpenRGD/rgd-cognition/pull/44),
other CLI verbs, a live Registry publication, Console invocation, deployment,
persistent activation and robot access are outside this acceptance.
