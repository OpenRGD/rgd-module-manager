# OpenRGD Module Manager

**MOD-CONS-01 · 0.1.0a1 · candidate.** [Consolidated source and compatibility checks](docs/MOD-CONS-01.md) cover Core #69, Registry #10 and the Console Rust consumer. The original 18-file transfer is documented in [bootstrap provenance](docs/BOOTSTRAP_PROVENANCE.md). Package publication and service deployment remain separate decisions.

The Manager is a host-side consumer of the OpenRGD distribution protocol. Core owns contracts, Registry owns release admission/catalog/trust and publication ledger, Manager owns local discovery, compatibility, resolution/lock, installation and lifecycle. Console, CLI and RGD-OS are clients, not parallel managers. No model/robot/actuator-specific logic in the Manager.

Implemented:
- LegacyReader: reuse the exact reviewed Registry v0.1 backend for catalog and integrity status, compatible with existing Console v0.4A public shape; no binary paths. Exact release selection; no fetch, build, resolve executable, mutation or automatic activation.
- Authenticated preview: relocate the actual Registry #8 TUF consumer byte-for-byte. Use the original release-admission helpers from integrated Core, independently provisioned trust root and retained view. Programmatic PreviewView wrapper (as-of review only, no installation eligibility).
- Read-only CLI for legacy catalog/status. Existing legacy path remains separate from signed preview. Legacy READY means existing backend local integrity check, not health, calibration, trusted build or permission.

- Common discovery, exact dependency graph and deterministic Deployment Lock: [EXT-01C.2 planning API](docs/PLANNING.md). No installation authority or automatic fallback.

- [Offline artifact acquisition and eligibility](docs/MOD-DIST-01D.md) verifies a complete wheel set and its signed evidence under an authenticated preview lock. Preview installation stays on hold.

- [Published catalog consumption and recovery](docs/MOD-DIST-01D.2.md) authenticates both Registry targets in one refresh. The existing store retains the exact pair across restarts. Owner inspection and acquisition check current disposition and publication receipts separately from the advisory lock.

- [Package dependency closure and host compatibility](docs/MOD-DIST-01D.3.md) checks each published wheel against an isolated, owner-pinned set of local dependencies and the current interpreter. Standalone closure checks authorize no installation.

- [Native dependency and isolated runtime review](docs/MOD-DIST-01D.4.md) compares PERIPH and Cognition wheels and records the remaining admission decisions. Static evidence alone grants no permission to load native code.

- [Target-specific dependency evidence](docs/MOD-DIST-01D.4A.md) replays the Registry-approved policy on the current host and checks exact native extension hashes offline. No extension is loaded.

- [Dependency publisher verification](docs/MOD-DIST-01D.4B.md) checks the original producer lock and signed PyPI publisher evidence under the current Registry decision. Publisher evidence alone grants no permission to install.

- [Authenticated CLI acquisition](docs/MOD-DIST-01D.4F.md) retains the published closure and checks isolated planning eligibility against a pinned base interpreter.

- [Authorized isolated wheel installation and recovery](docs/MOD-DIST-01D.4G.md) uses the local Manager operator, InstallationEngine and JobJournal for a single published CLI in a private prefix. The installed environment remains inactive. The existing network profiles exclude wheel jobs.

- [Authorized on-demand CLI execution and containment](docs/MOD-DIST-01D.4H.md) adds a separate local decision to run the installed entry point once with `status`. The Manager checks current publication, consent, integrity and the expected response. No persistent activation or remote launch.

- [Declarative runtime profiles and authorized commands](docs/MOD-DIST-01D.4I.md) let authors describe fixed CLI commands and tighter resource limits for one wheel. Inspect the [example](contracts/cli-runtime/v0.1.0/example.json) offline. Each invocation needs independent owner admission and a fresh terminal decision.

- Explicit local legacy installation candidate: [Installation Engine](docs/INSTALLATION.md). Preview locks remain non-installable. Legacy native helper extraction only; no Console cutover or install CLI.

- Durable local jobs, explicit restart reconciliation and scoped passive adapter lifecycle: [Jobs & Lifecycle](docs/JOBS_LIFECYCLE.md). No automatic retry, startup launch or production provider adapter.

- Read-only versioned local service and consumer CLI: [Manager Service & Consumer ABI](docs/SERVICE.md). No remote mutation, install or automatic startup.

- [EXT-01C.5B.2B authenticated Console reads](docs/EXT-01C5B2B.md) qualify the existing Rust client with a separate Manager UID on isolated loopback. Explicit opt-in and restart approval are required.

- [EXT-01C.6 authorized install ABI](docs/EXT-01C6.md) offers a separate opt-in qualification profile for Calibration 0.2.0. The direct operator and Console use separate identities. Approval, durable submission, run and recovery remain explicit.

No new catalog. No vendoring of Core schemas. Transitional pinned checkouts are required (see UPSTREAM_PINS.json); not a standalone distributable wheel with all contract dependencies yet. No automatic upstream download by this package. Source provenance and extracted blob pin verified in CI.

## Usage (trusted local pinned checkouts)

```bash
# In a disposable test checkout: explicitly choose an isolated prefix.
PYTHONPATH=src:/path/to/pinned/rgd-modules python -m rgd_module_manager.cli --prefix /tmp/rgd-manager-review legacy-catalog
PYTHONPATH=src:/path/to/pinned/rgd-modules python -m rgd_module_manager.cli --prefix /tmp/rgd-manager-review legacy-status org.openrgd.calibration 0.2.0
```

Preview and planning require the five reviewed Core contract paths (module-publication, release-ledger, release-admission, module-planning, manager-service v0.1.0), the optional preview dependencies and an independently provisioned trust root. The [offline catalog guide](docs/MOD-DIST-01C.1.md) covers opt-in service bootstrap, authenticated restart and explicit recovery. Programmatic users retain their own cache and view as described in [the architecture](docs/ARCHITECTURE.md). The local Unix service and isolated TLS qualification are opt-in. No public listener is provided. Authorized operations have their own private lab entry point. Use private operator-controlled roots, stable local inputs and protected cache; no hostile filesystem/concurrent cache guarantees.

Read docs/EXTRACTION_MAP.md for exact sources and phased cutover. No changes to installed versions, legacy Registry, Core, Console, CAL or robots.
