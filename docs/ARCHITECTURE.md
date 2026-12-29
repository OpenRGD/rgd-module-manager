# Architecture — proposed owner boundary

## Decision record EXT-01C.1

Separate repository and version lifecycle. The official Module Registry remains OpenRGD/rgd-modules. The Manager does not issue admission, sign publisher releases, write the Registry ledger, or decide physical effects. Core contracts remain canonical. Transport, language and deployment placement are implementation choices, not protocol mandates. This initial Python package recovers existing Python code; do not impose Python on implementations of the standard.

| Layer | Owner | First extraction |
|---|---|---|
| catalog/trust | Manager client | actual TUF preview read and legacy local catalog adapter |
| resolver/lock | Manager | EXT-01C.2 exact graph, no automatic provider selection |
| deployment/install | Manager | EXT-01C.3 reviewed native/source adapter, stage/verify/commit |
| lifecycle | Manager | EXT-01C.4 explicit jobs, recovery, supervised enable/start/stop; no motion |
| policy/host | local authority + Manager | independently selected scoped policy; host facts and grants distinct |
| interfaces | Console, CLI, OS | same Manager protocol; UI has no authoritative gate |
| specialist operation | module owner + reviewed adapter | Calibration inspect not moved into generic runtime |

Read paths are not execution. A reviewed preview is never installable. Legacy registry v0.1 is separately identified and not promoted to the authenticated profile. Future exact plans must bind catalog identity/snapshot, dependency lock, host/policy, operation and explicit approval; resolve/install/enable/start are distinct. No graph or lock shape is frozen in this wave. Device access remains under PERIPH; physical effect/safety under independent Core/Somatic authorities. No robot-specific assumptions.

## Interface candidate

LegacyReader(prefix).catalog() returns the existing Console envelope (legacy bridge, not a universal schema). status(module_id, version) requires an exact key. It delegates local integrity checks to the pinned legacy backend; READY is not runtime readiness. No direct read of binary paths by clients.

refresh_preview(catalog_raw=..., catalog_id=..., ledger_id=..., cache_dir=..., metadata_base_url=..., fetcher=..., bootstrap=..., prior_raw=...) -> PreviewView. The extracted verifier authenticates the direct registry target, validates scope, exact bytes and monotonicity. Caller explicitly provisions root/cache/transport and retains last accepted bytes independently. View.catalog() is a defensive copy, select(id,version) is exact and fails for withdrawn/revoked, verify_artifact(id,version,bytes) checks only bytes. retained_bytes returns the exact authenticated raw target. View represents an as-of snapshot; it is not a capability or fresh runtime authority. Do not use old view to bypass failed refresh. The [local service profile](MOD-DIST-01C.1.md) provides atomic persistence and an exclusive owner for the service lifetime. Other callers remain responsible for their own storage and coordination.

No automatic fallback or mixed catalog resolution or source/build re-verification in preview consumer. C.3 local legacy installation and C.4 local jobs/passive lifecycle are separate candidate APIs; preview remains read-only. See docs/INSTALLATION.md and docs/JOBS_LIFECYCLE.md. Core wire helper currently has transitive schema imports through proposal and ledger_contract; these are pinned contract code, not issuer execution or SQLite. Stable packaged SDK/export and production admission remain prerequisites for independent shipping. C.5A defines a shared versioned read-only ABI and local Unix transport (docs/SERVICE.md); no HTTP or mutation endpoint exposed.

## Extraction gates

C.1 source and interface parity, exact pins, no mutable deployment paths, no behavior change upstream. C.2 versioned common discovery/plan/status contract and dependency resolver/lock, isolated host profiles. C.3 extract/review native source installer including process/locking/error recovery and actual transaction durability, preserve existing Calibration paths and approval semantics. C.4 durable jobs and non-actuating lifecycle. C.5 Console/CLI bridge with rollback; production manager cutover only after a second real supported module and independent acceptance. EXT-01B.4 production admission, TUF publication/custody/recovery stay separate gates. Current Console service and Docker image remain unchanged.
