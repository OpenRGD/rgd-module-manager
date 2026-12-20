# Extraction inventory — verified sources

Date: 2026-11-29. Exact source commit pins in UPSTREAM_PINS.json. All three upstream repositories use MIT; preserve source attribution. The staged and imported sources contain only public candidate code, no device data, tokens, machine config or installed packages.

| Current source | Responsibility | Decision |
|---|---|---|
| Registry rgd_registry/core.py: catalog, entry | indexed descriptor read, identity validation | keep canonical Registry v0.1; use pinned read adapter |
| Registry core.py: default_prefix, status_of, _source_tree_digest, _verify_upstream_manifest, _digest | installed state/integrity | reuse, then extract local state implementation in C.3; preserve hash/path semantics |
| Registry core.py: install, _fetch_pinned, _run, _host, resolve_binary | explicit source/build workflow, subprocess and executable lookup | do not copy now; review source trust, host policy, races, dependency/build scripts, durable transactions |
| Registry tools/catalog_preview_client.py (#8) | TUF authenticated read-only catalog | byte-exact extraction to preview_client.py; registry original remains until owner cutover |
| Registry tools/project_catalog.py, release_ledger.py, provenance_ledger_authority.py | admission projection, private writer, trust/provenance | remain Registry; never imported by Manager consumer |
| Console services/module-agent/server.py: safe_public_status, ModuleManager.catalog | legacy public read view | adapted to LegacyReader; actual Console parity tests |
| Console server.py: normalize_install_request, start_install, _install_worker, job | explicit confirmation, duplicated safety checks, bounded in-memory job map, one busy thread | C.3/C.4 reviewed migration; confirmation is intent, not a security grant; volatile jobs require recovery |
| Console services/module-agent/calibration_passive.py | ZIP validation and passive typed inspect with exact CAL pin | keep specialist adapter; no generic arbitrary command API |
| Console services/api/src/module_manager.rs | private agent relay, API validation, CAL response | remain thin authorized transport, future common protocol; do not change routes now |
| Console apps/web/src/components/module-manager.tsx | dynamic catalog, presentation, duplicate eligibility, job polling, calibration panel | remain UI; move authoritative decisions to Manager later |
| Console deploy/Dockerfile.module-agent | embeds Registry commit, nonroot uid10002, no host devices | no deployment change; future pin replacement after explicit cutover |

Console main at b331dd32415eeda0d107676920a6dea91170cc4f still embeds Registry 0268b3748042d04fd3561553616388368881e04a in Dockerfile. Candidate Registry #8 preserves same legacy runtime source; preview client comes from #8 exact pin. Read adapter checks same catalog/status behavior against deployed-code baseline. No claims about actual current robot installation; no live host contact. Production installation path and installer remain in place.

## Transfer and cutover protocol

The dedicated public repository OpenRGD/rgd-module-manager has been initialized. Exact source import commit `4e26d464ff26f7bbce8da10c6c14c93e6ed51bfd` preserves all 18 file modes and Git blob IDs from staging commit `373356271d25cb96bf9c75dc2877a2124a879c6c`. See [bootstrap provenance](BOOTSTRAP_PROVENANCE.md). Subsequent documentation edits update the owner boundary without modifying the extracted implementation, tests or upstream pins.

Review this bootstrap in the independent repository and rerun its CI. Do not merge the staging subtree into Registry main. Do not delete original Registry code, change the Console image/pin or migrate any robot before independent parity and explicit cutover approval. The Registry remains authoritative for publication and existing legacy installs until the reviewed host-side migration. No production authority is granted by this import.
