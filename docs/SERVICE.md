# EXT-01C.5A — Manager Service & Consumer ABI

**2026-11-29 · candidate · no deployment.** Stacked on Manager #4 exact `90f355634b4008cc86fb3486aa4febbb3877d35f`. Canonical Core [#36](https://github.com/OpenRGD/openrgd/pull/36) exact `9c313230fd16ab660f5d191d2379494cd1f706fc`. Registry and Console pins unchanged. Shared schema and semantic validators are imported from Core, not copied. No robot-specific logic, new catalog, installer, supervisor or state database.

## Owner boundary and service profile

Console's existing Module Agent serves internal HTTP catalog/health/install/jobs/CAL specialist endpoints, with Rust relay. C.5A introduces an independent, transport-neutral JSON ABI rather than reproducing those internal HTTP endpoints. Console API, CLI and RGD-OS can become clients. This is **not** a replacement for the running Console or an HTTP bridge. Only the new Python reference consumer is implemented; Rust/OS consumer interoperability and authorization review belong to C.5B. No browser directly connects to Manager. CAL inspection stays specialist.

Service owner constructs InstallationEngine, opens existing JobJournal, and optionally supplies the same owned Lifecycle instance. A separate service instance never adopts another supervisor's child. No initialization/reset, job reconciliation, active probes, lifecycle state change, provider execution, Git/Cargo, automatic startup or retries on service open or requests. Existing legacy CLI unchanged.

| Method | Typed result |
| --- | --- |
| manager.describe | ABI version, methods, discovery sources, optional preview digest; not health |
| discovery.list | Explicit source DiscoveryReport |
| discovery.status | Exact release entry and source commitment |
| jobs.list | Ordered exclusive cursor, max 32 jobs per response |
| jobs.get | Historical durable job state and receipt digest; no stored policy/plan bytes |
| lifecycle.status | Independent installation/integrity/activation/execution/health, no active probe |
| planning.preview | Optional exact deterministic preview lock and digest |

Preview is optional, **as of** an authenticated PlanningSession supplied by trusted local service owner with independently selected exact HostContext and PlanningPolicy. Client supplies expected catalog digest and exact root request only; no transport, host, policy, path or command fields. Session is not refreshed by requests, and no live revocation/freshness claim. Owner must provision and refresh retained view externally; no fallback. The standalone service CLI deliberately exposes legacy-only discovery. Programmatic preview configuration is tested with actual TUF-authenticated synthetic graph, not real production release admission. All preview locks remain non-installable. Discovery list is bounded by the frame and shared parser; oversized result rejects with fixed error, no partial truncation. Jobs paging is not a frozen snapshot across multiple calls.

## Transport

Linux same-UID AF_UNIX SOCK_STREAM only. Absolute socket path under an existing owner-only directory (no symlink ancestors), owner UID, mode 0600 socket; nonroot server; verify both peer UIDs with SO_PEERCRED before dispatch/response. Explicit local path and expected UID, no request-defined destination, no automatic reconnect or downgrade. Local UID is OS identity, not individual user authorization, and same-UID programs are trusted. No cross-UID, container, network, TLS or remote access. Stable private directory assumption; not protection against a malicious same-UID process or privileged owner. Existing endpoint never replaced; normal close unlinks only the created socket inode, crash leftovers require explicit review and cleanup.

4 byte unsigned network-order length (1..65536), followed by exact UTF-8 JSON; sender half-closes write, receiver requires EOF after frame. One request and one response; reject oversize, truncated, trailing bytes, invalid method/version, duplicates, malformed or unauthorized connection without unbound response. Valid request receives typed correlated OK or fixed-code ERROR. Strict ABI checks on client/server; request ID + method + exact raw request SHA256, ephemeral service instance ID, not an authorization or replay token. Bounded monotonic I/O deadlines; single connection at a time, bounded backlog; backend read/verification time not strictly bounded by socket deadline, no asynchronous worker or service-wide DoS guarantees. No raw exception, subprocess output, credentials or filesystem path exposed. Read-only authenticated operations do not authorize any mutation.

## Explicit local usage

After creating an isolated private prefix and initializing the journal using reviewed C.4 API, create a private socket directory (0700). Run with the existing pinned dependency paths (see UPSTREAM_PINS.json), as nonroot. No commands should be run on production robot before cutover review.

```bash
python -m rgd_module_manager.service --prefix /absolute/private/prefix --socket /absolute/private/socket-dir/manager.sock
# Another terminal, same UID, same pinned contract paths:
python -m rgd_module_manager.consumer_cli --socket /absolute/private/socket-dir/manager.sock describe
python -m rgd_module_manager.consumer_cli --socket /absolute/private/socket-dir/manager.sock discover LEGACY_LOCAL
python -m rgd_module_manager.consumer_cli --socket /absolute/private/socket-dir/manager.sock jobs --limit 16
```

Consumer stdout JSON, exit 0 for OK, 2 for typed rejection or transport failure. No install/start/stop/reconcile method. Future external mutation ABI requires independently authenticated operator authority, exact approval, bounded process isolation/cancellation and durable process-owner recovery; cannot simply expose in-process C.3/4 methods. No production cutover, automatic process adoption or deletion, TUF preview installation, OS image, package release or actual device access.

## Evidence

CI verifies real socket process and CLI, same-UID peer and private mode, malformed frames and no-mutation boundary, read-only durable job observations and restart instance change, actual TUF-signed synthetic diamond planning through local socket, existing Manager/Core regressions and original pinned Calibration smoke. Negative peer mismatch simulated via patched peer lookup; no cross-UID deployment test. All source pins exact.
