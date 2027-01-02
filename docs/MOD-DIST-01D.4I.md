# MOD-DIST-01D.4I · Declarative runtime profiles and authorized command admission

**Local candidate for deterministic, read-only CLI commands.** An author can
describe multiple operations for the one external console script verified by
[Core #100](https://github.com/OpenRGD/openrgd/blob/a1066436aec8e2efc3dc328261d2fb3052c77329/contracts/build-provenance/v0.3.0/ON_DEMAND_CLI.md).
The Manager owner chooses one command, pins its exact arguments and expected
output, and decides separately whether to run it once.

[Registry #18](https://github.com/OpenRGD/rgd-modules/tree/a8cca7b85eed8acd8d6aae03ed905036b11e0439)
continues to authenticate the published release and original CLI binding.
The new file is a local proposal. Its digest must be reviewed independently.
The release signature does **not** cover it. Do not put it into the wheel,
manifest, EXT descriptor, TUF mapping or `rgd.commands` facade. Transport in
the published catalog needs a separate Core and Registry contract decision.

## For module authors

Start with the [complete profile](../contracts/cli-runtime/v0.1.0/example.json)
and [JSON Schema](../contracts/cli-runtime/v0.1.0/cli-runtime.schema.json).
Use the exact Core `ModuleReleaseKey` and root wheel digest. The installed
entry point, target, interpreter, native extensions and mounts are fixed by
the Manager. They cannot be supplied by a command.

For example, the following `commands` value proposes two operations.

```json
{
  "status": {"options": {}, "limits": {}},
  "demo": {
    "options": {"events": 4},
    "limits": {"wall_seconds": 6, "cpu_seconds": 2, "address_space_mib": 256, "output_bytes": 2048}
  }
}
```

Use the trusted Python verifier and `PAIRED_CONSUMER` imports from
[the existing driver](../scripts/check_cli_distribution.sh). From this
checkout, inspect the exact bytes without a prefix, installation, Registry
writer or module import.

```bash
PYTHONPATH="$PAIRED_CONSUMER" python -B -m rgd_module_manager.cli_profile --check \
  < contracts/cli-runtime/v0.1.0/example.json
```

This returns the profile digest and ordered argument vectors. Use `--schema`
to export the schema, or `cli_profile.declare(module_id=..., module_version=...,
artifact_sha256=..., commands=...)` to generate validated bytes. Inspection
does not authorize any command.

- Maximum 8,192 bytes of strict UTF-8 JSON. Duplicate keys, floats and
  unknown fields are rejected. The schema references Core's existing
  vocabulary using the offline registry in `proposal`.
- One to 16 commands. Each key is the literal first argument. Each command
  has zero to four fixed named options, sorted by ASCII key and expanded
  as separate `--name` and `value` tokens. The caller supplies only the key.
  Options are public metadata. Never put secrets in them.
- Names and word values use at most 32 lowercase ASCII letters, digits
  and internal single hyphens, beginning with a letter. Other values are
  integers from 0 to 999999. No interactive input, free text, file paths,
  environment expansion, raw argument arrays, shell or alternate executable.
- The [D.4H Linux isolation rules](MOD-DIST-01D.4H.md) always apply. No
  network, subprocesses or writable filesystem. Every omitted limit uses
  the Manager ceiling. Each explicit integer may only narrow its range.

| Limit | Minimum | Ceiling | Enforcement |
| --- | ---: | ---: | --- |
| `wall_seconds` | 1 | 8 | Supervisor deadline including bootstrap and final checks |
| `cpu_seconds` | 1 | 3 | Hard worker CPU limit before release |
| `address_space_mib` | 64 | 384 | Worker address space limit |
| `output_bytes` | 1 | 16384 | Response after the internal readiness marker |

## For the Manager owner

Follow [D.4G](MOD-DIST-01D.4G.md) and [D.4H](MOD-DIST-01D.4H.md). Keep
the received proposal and independent policy in private owner custody,
as separate regular, single-link 0600 files under 0700 directories.
Store the original profile bytes verbatim. Whitespace changes its digest.
Review the producer's semantics separately. A command name alone cannot
guarantee that a module behaves as described.

The `openrgd.local-cli-execution-policy.v0.2-candidate` file requires all
[D.4H policy fields](MOD-DIST-01D.4H.md#owner-decision), with the following
exact selection in place of fixed status. Maximum policy size is 4,096 bytes.

| Field | Independent owner decision for the example |
| --- | --- |
| `profile_sha256` | `sha256:728e6bcbb5f4490ba2d9baccf612afa09067b453ca75ff0e505f6ca4fef01d19` |
| `command_id` | `demo` |
| `argv` | `["demo","--events","4"]` |
| `expected_stdout_sha256` | `sha256:88be2a3ac8a7a2962668edba12d5a81863d75541dff19cde8d1614f732a3dc53` |

The owner supplies the exact local installation job, prefix and receipt
digests, UID and validity window. Both `revoked` and `grants_authority`
must be false. Do not copy a proposed digest into policy without independent
review. A different verb requires a separate owner decision, including
`status` on the same profile.

```python
from proposal import parse
from rgd_module_manager.lifecycle import Lifecycle

life = Lifecycle(jobs)  # Existing D.4G JobJournal with its provisioned WheelSource
plan = life.prepare_cli(jid, policy=owner_file, profile=profile_file, command_id="demo")
run_id = parse(plan)["run_id"]
# Only after inspecting the exact plan, request one fresh terminal decision.
result, response = life.run_cli(plan)
```

The v0.2 local execution plan binds the selection, full profile digest,
effective limits and all D.4H inputs. The Manager rereads both files and
rechecks the signed release, receipt and installed bytes. The one-shot
`RUN` challenge covers the entire plan and run ID. A changed input blocks
dispatch or stops a running command when observed. Success still requires
exit zero, no stderr and an exact approved JSON object. Raw output is never
stored in the journal.

The v0.2 result includes the selected command, exact arguments, profile
digest and effective sandbox. The existing journal retains the two
validated input documents once at intent so the Manager can verify the
decision without live files. The existing `cli_status` and `reconcile_cli`
methods preserve `NOT_DISPATCHED` and `OUTCOME_UNKNOWN` with no retry.
The v0.1 status-only call and historical results remain readable. Supplying
only one of `profile` and `command_id` fails. No failed v0.2 request can
fall back to v0.1. Do not downgrade a prefix containing v0.2 events.

## Acceptance boundary

[Tests](../tests/cli_admission.py) use the disposable D.4E publication of
[COG #43 Foundation](https://github.com/OpenRGD/rgd-cognition/tree/c0a1f4aea9db3a890079e2c3b3014c50870d33ad).
The declared `demo --events 4` processes four synthetic events and returns
865 bytes. The independently pinned response describes unbound identity,
no network provider and no actuation. The same installation retains the
original 463-byte `status` response. The example release ID is test-only.
The terminal is simulated. Live IAM, Console invocation, generic native
code qualification, deployment, service activation and physical access
remain outside this candidate.
