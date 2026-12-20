# MOD-CONS-01 · Module Manager consolidation

20 December 2026 · Candidate source integration

The Manager consumes Core contracts and Registry release information.
Existing Console, CLI and OS clients can share one host service. The
current service offers read-only operations within a private Linux user
session. Local installation, jobs and passive processes run only in
explicitly provisioned test environments during this qualification.

## Retained history

| Review | Exact revision | Scope |
|---|---|---|
| [#1](https://github.com/OpenRGD/rgd-module-manager/pull/1) | `179e93d73674c15e9e04d8242d0ccab17cd86630` | [Standalone import](BOOTSTRAP_PROVENANCE.md) and Console parity |
| [#2](https://github.com/OpenRGD/rgd-module-manager/pull/2) | `da33492ca7aa923bea5400c1ed7ddbc58ebeacb3` | [Discovery and exact planning](PLANNING.md) |
| [#3](https://github.com/OpenRGD/rgd-module-manager/pull/3) | `110ba4c701fdb32830bbc1b5170484101b606486` | [Local legacy transaction](INSTALLATION.md) |
| [#4](https://github.com/OpenRGD/rgd-module-manager/pull/4) | `90f355634b4008cc86fb3486aa4febbb3877d35f` | [Job journal and recovery](JOBS_LIFECYCLE.md) |
| [#5](https://github.com/OpenRGD/rgd-module-manager/pull/5) | `acd89eb774e0223ce82df487902918bf9f06294b` | [Local service and CLI](SERVICE.md) |

Keep all five branches and their eleven commits. The implementation under
`src/` retains tree `546737e68cd524b37c38336dda72efcd2321084f`. The
[original transfer](BOOTSTRAP_PROVENANCE.md) is complete. Registry #9
remains historical staging outside the catalog source tree.

## Paired inputs

The [checkout manifest](../UPSTREAM_PINS.json) and
[workflow](../.github/workflows/ci.yml) now select the following sources.

| Purpose | Revision | Compatibility check |
|---|---|---|
| [Core #69](https://github.com/OpenRGD/openrgd/pull/69) | `b06d556291883006d530590a12663059c510184e` | Shared contracts from integrated Core. The eight incoming EXT packages match Core #36. |
| [Registry #10](https://github.com/OpenRGD/rgd-modules/pull/10) | `5cc9c83b5b496b570124407df4a16655348eb5c6` | Test the generated catalog in its own process. Reuse the producer suites and the original preview client bytes. |
| Registry v0.1 | `0268b3748042d04fd3561553616388368881e04a` | Preserve the deployed-code reference for Calibration 0.2.0 and local receipts. |
| Console legacy | `b331dd32415eeda0d107676920a6dea91170cc4f` | Check old catalog presentation against the actual Module Agent. |
| [Console #24](https://github.com/OpenRGD/rgd-console/pull/24) | `9a3563698ac37470ecd8d50ead7cf0c88857d528` | Compile the existing Rust consumer against integrated Core and exercise the Python service in isolation. |

The historical inputs (Core #36 and Registry #8) remain available in the
[previous manifest](https://github.com/OpenRGD/rgd-module-manager/blob/acd89eb774e0223ce82df487902918bf9f06294b/UPSTREAM_PINS.json).
No Console, Core or robot configuration changes follow from this checkout.

## Reproduction and limits

Use a non-root Linux account with private Unix sockets. Check out the four
entries above the Console #24 row under their manifest names in a separate
directory. Install the test dependencies from the workflow, then run

```bash
bash scripts/conformance.sh /absolute/path/to/upstream
```

The verifier checks revisions and local changes in the supplied inputs.
Keep those directories free of generated files and bytecode. The
[paired tests](../tests/test_consolidated_registry.py) verify the real
Registry import path, exact discovery, independent lifecycle state and
fixed failures without modifying the journal. Both local snapshots retain
Calibration 0.2.0. CAL 0.2.1, the IMU proposal and passive Visual preview
remain outside that catalog. A failed preview request stays unavailable.

CI also exercises the original pinned Git/Cargo build and passive
Calibration inspection in disposable roots. The independent Rust check
uses the Console lockfile and Rust 1.90.0. Python-only dispatch checks
cannot substitute for the real socket and client tests.

## Handoff

- [Console 028A.2](https://github.com/OpenRGD/rgd-module-manager/pull/5#issuecomment-7887041229)
  needs authenticated service identity across users or containers, restart
  handling, a single owner of the install prefix and journal, and a tested
  transition back to the existing backend. Keep the two installers away
  from the same writable prefix.
- 028A.3 needs a separate operator approval contract for exact plans,
  idempotent jobs and explicit recovery. The read service stays read-only.
- [Core R04](https://github.com/OpenRGD/openrgd/blob/b06d556291883006d530590a12663059c510184e/docs/reconciliation/core-cons-01/README.md#r04)
  requires real admission and a host-specific dependency lock before a
  wheel can be installed. Test the passive Visual package first, with
  integrity checks, a receipt, restart recovery and rollback. PERIPH
  retains physical acquisition. Native CAL builds need separate review.
