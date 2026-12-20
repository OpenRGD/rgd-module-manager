# OpenRGD Module Manager

**MOD-CONS-01 · 0.1.0a1 · candidate.** [Consolidated source and compatibility checks](docs/MOD-CONS-01.md) cover Core #69, Registry #10 and the Console Rust consumer. The original 18-file transfer is documented in [bootstrap provenance](docs/BOOTSTRAP_PROVENANCE.md). Package publication and service deployment remain separate decisions.

The Manager is a host-side consumer of the OpenRGD distribution protocol. Core owns contracts, Registry owns release admission/catalog/trust and publication ledger, Manager owns local discovery, compatibility, resolution/lock, installation and lifecycle. Console, CLI and RGD-OS are clients, not parallel managers. No model/robot/actuator-specific logic in the Manager.

Implemented:
- LegacyReader: reuse the exact reviewed Registry v0.1 backend for catalog and integrity status, compatible with existing Console v0.4A public shape; no binary paths. Exact release selection; no fetch, build, resolve executable, mutation or automatic activation.
- Authenticated preview: relocate the actual Registry #8 TUF consumer byte-for-byte. Use the original release-admission helpers from integrated Core, independently provisioned trust root and retained view. Programmatic PreviewView wrapper (as-of review only, no installation eligibility).
- Read-only CLI for legacy catalog/status. Existing legacy path remains separate from signed preview. Legacy READY means existing backend local integrity check, not health, calibration, trusted build or permission.

- Common discovery, exact dependency graph and deterministic Deployment Lock: [EXT-01C.2 planning API](docs/PLANNING.md). No installation authority or automatic fallback.

- Explicit local legacy installation candidate: [Installation Engine](docs/INSTALLATION.md). Preview locks remain non-installable. Legacy native helper extraction only; no Console cutover or install CLI.

- Durable local jobs, explicit restart reconciliation and scoped passive adapter lifecycle: [Jobs & Lifecycle](docs/JOBS_LIFECYCLE.md). No automatic retry, startup launch or production provider adapter.

- Read-only versioned local service and consumer CLI: [Manager Service & Consumer ABI](docs/SERVICE.md). No remote mutation, install or automatic startup.

No new catalog. No vendoring of Core schemas. Transitional pinned checkouts are required (see UPSTREAM_PINS.json); not a standalone distributable wheel with all contract dependencies yet. No automatic upstream download by this package. Source provenance and extracted blob pin verified in CI.

## Usage (trusted local pinned checkouts)

```bash
# In a disposable test checkout: explicitly choose an isolated prefix.
PYTHONPATH=src:/path/to/pinned/rgd-modules python -m rgd_module_manager.cli --prefix /tmp/rgd-manager-review legacy-catalog
PYTHONPATH=src:/path/to/pinned/rgd-modules python -m rgd_module_manager.cli --prefix /tmp/rgd-manager-review legacy-status org.openrgd.calibration 0.2.0
```

Preview and planning require the five reviewed Core contract paths (module-publication, release-ledger, release-admission, module-planning, manager-service v0.1.0), the optional preview dependencies and explicit TUF cache/transport/bootstrap/prior bytes. API is documented in docs/ARCHITECTURE.md; no network-facing API or install command; local read-only Unix service is opt-in. Use private operator-controlled roots, stable local inputs and protected cache; no hostile filesystem/concurrent cache guarantees.

Read docs/EXTRACTION_MAP.md for exact sources and phased cutover. No changes to installed versions, legacy Registry, Core, Console, CAL or robots.
