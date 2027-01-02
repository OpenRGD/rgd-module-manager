# MOD-DIST-01D.4J · Authenticated CLI profile consumption

Candidate on [Manager #21](https://github.com/OpenRGD/rgd-module-manager/pull/21).
Use the [Core contract](https://github.com/OpenRGD/openrgd/blob/d30a2ad489ca8bdc2cb8ac45d3e0251a2988a9ad/contracts/build-provenance/v0.3.0/RUNTIME_PROFILE.md)
at `d30a2ad489ca8bdc2cb8ac45d3e0251a2988a9ad` and
[Registry procedure](https://github.com/OpenRGD/rgd-modules/blob/39d751a7a3b0f268807ccf29db184690a213f61e/docs/MOD-DIST-01D.4J.md)
at `39d751a7a3b0f268807ccf29db184690a213f61e`. The [driver](../scripts/check_cli_distribution.sh)
pins these checkouts, R04, the published pair ABI and the Foundation source.
The Registry writer is only part of producer-side testing.

## Owner procedure

1. Use [D.4F acquisition](MOD-DIST-01D.4F.md). The release evidence contains
   the complete policy at `runtime/release-policy.json`. Both publication
   roles commit to the same digest. The Manager uses the current authenticated
   catalog and the Core resolver to reconstruct that exact policy from the
   admission, CLI mapping, reviewed builder evidence and local owner pin.
   The v0.2 eligibility report exposes `releases[].runtime_profile` on
   profiled rows. The caller supplies no command file.
2. Follow [D.4G](MOD-DIST-01D.4G.md) with a fresh installation approval.
   A profiled wheel has a v0.2 plan and receipt with `release_policy_sha256`
   and `profile_sha256`. Its state is `installed_inactive`. Installation
   cannot approve execution.
3. Review the current offer from the owner process with the provisioned
   WheelSource, retained catalog and original lock. Inspect command semantics
   and expected output separately. The offer is read-only and cannot mint a
   grant. Keep the Manager's original prefix and the exact artifact evidence.

```python
from rgd_module_manager.lifecycle import Lifecycle

life = Lifecycle(journal)
offer = life.cli_commands(jid)
commands = offer["profile"]["commands"]
```

4. Independently provision a [D.4I local policy](MOD-DIST-01D.4I.md) for
   exactly one command, profile digest, argument vector, expected output,
   receipt, job, prefix, UID and validity window. To request a single run
   supply only its identifier and the local policy path.

```python
plan = life.prepare_cli(jid, policy=owner_file, command_id="demo")
# Review the complete plan. The owner must answer a fresh RUN challenge.
summary, response = life.run_cli(plan)
```

| Evidence | Prior D.4E publication | Profiled D.4J publication |
| --- | --- | --- |
| Release policy | Exact D.4A policy | Entire D.4J document |
| Wheel plan and receipt | v0.1 | v0.2 |
| Command source | D.4H fixed status or D.4I local path | Manager custody only, explicit command required |
| Local execution policy | v0.1 or v0.2 | v0.2 with exact profile pin |
| Execution plan and result | v0.1 or v0.2 | v0.3 including full policy and profile pins |

The Manager rechecks the publication and installation on review and run.
It compares retained policy bytes through dispatch and completion. A local
override, missing policy, wrong output, stale pair, withdrawal or revocation
cannot select another command source. Even `status` requires explicit
admission on profiled releases. Only an unprofiled release can use the
prior paths. Do not downgrade an enrolled prefix.

Use `life.cli_status(run_id)` and `life.reconcile_cli(run_id)` for history.
The same JobJournal retains the exact declaration and policy at intent.
A lost outcome remains `OUTCOME_UNKNOWN` and is never retried. Reading
history after losing the live inputs does not re-enable a command.

## Evidence boundary

[Acceptance](../tests/cli_publication.py) uses a test namespace, disposable
signing keys, a simulated terminal and the real COG #43 Foundation wheel
on CPython 3.10.22 Linux x86-64. The offer uses the existing read-only
sandbox. The two commands process synthetic events or local status only.
The Foundation reference is the [pinned candidate](https://github.com/OpenRGD/rgd-cognition/tree/c0a1f4aea9db3a890079e2c3b3014c50870d33ad).
There is no Console invocation, live operator identity, general native code
qualification, deployment, provider connection, activation or physical access.
