# MOD-DIST-01D.2 · Published catalog consumption, persistence and recovery

**Offline owner profile, v0.2 candidate.** The Manager can verify a private
Registry publication for an exact release and acquire a complete published
set. Installation remains **HOLD**. The Console service keeps its read-only
v0.1 ABI. No deployment, online update, service admission or activation.

| Input | Reused boundary |
| --- | --- |
| [Manager #12](https://github.com/OpenRGD/rgd-module-manager/tree/227b19719f72ebdc485ffe4bdfee38da1dc689af) | [Owner store and service](MOD-DIST-01C.1.md), advisory planning and [wheel acquisition](MOD-DIST-01D.md) |
| [Core #92](https://github.com/OpenRGD/openrgd/blob/a6829a7341213568519210a4ebfd3ae0a0f14f02/contracts/release-admission/v0.2.0/README.md) | `validate_pair`, `check_pair_successor` and `select_published` |
| [Registry #13](https://github.com/OpenRGD/rgd-modules/blob/d4eeae581153ec828acdbb2f6b16ec8c9f443e09/docs/MOD-DIST-01D.1.md) | [Pair reader](https://github.com/OpenRGD/rgd-modules/blob/d4eeae581153ec828acdbb2f6b16ec8c9f443e09/tools/published_reader.py), relocated with only its preview import changed. CI compares the actual files. |

## Owner inputs

Keep the private Linux prefix, initialized journal, unprivileged user,
clock, stable paths and independent pins from the [catalog guide](MOD-DIST-01C.1.md).
Use its `preview` dependencies and the `acquisition` extra for wheel checks.
The [test script](../scripts/check_published.sh) gives the consumer paths
at the reviewed Core revision. Add `release-admission/v0.2.0` alongside
the original v0.1 helpers. Only the stock service needs the pinned legacy
backend. The owner commands need no publisher, Registry writer, signing key
or build tool. The original preview profile still works on its original pins.

Use a separate, owner-provisioned configuration with the same closed v0.1
fields, these two changes and no overrides from the bundle or client.

- Set `schema_version` to `openrgd.manager-catalog-config.v0.2-candidate`.
- Add `published_sha256` for the exact published bytes. Retain the independent
  `root_sha256`, `timestamp_sha256`, `catalog_sha256`, `host`, `policy` and
  `grants_authority=false`. Every digest uses `sha256:` and 64 lowercase hex
  digits. A publication may advance while the entire preview stays identical.

Use absolute paths, private directories (0700) and single-link regular files
(0600). The offline bundle contains exactly `timestamp.json`, `snapshot.json`,
`targets.json`, `catalog.json` and `published.json`. Add `root.json` only at
first enrollment. The two catalog files are the exact bytes of direct TUF
targets `catalog/preview-v0.1.json` and `catalog/published-v0.2.json` from one
refresh. Each input has a 65,536-byte limit. Core bounds the pair to 16 keys.
Preserve whitespace. Signing, independent approval and the private admission
ledger remain with Registry.

## Enrollment and refresh

Run one command at a time. Stop the previous reader before switching inputs
or running an owner inspection. The service holds the existing prefix lock.
Use one of these enrollment paths.

```bash
manager=(python -m rgd_module_manager.service --prefix "$PREFIX" --socket "$SOCKET")
# New catalog in a reviewed prefix with its existing journal.
"${manager[@]}" --catalog-config "$CONFIG" --catalog-bundle "$INITIAL" --catalog-bootstrap
# OR one-way adoption from a ready v0.1 preview, under the exact same metadata.
"${manager[@]}" --catalog-config "$CONFIG" --catalog-bundle "$PAIR" --catalog-adopt-pair
```

Adoption requires the identical retained preview and three metadata files.
The original retained root authenticates them again and the same top-level
targets must already commit to the supplied published bytes. If the older
view lacks that commitment, first complete a normal authenticated v0.1
refresh to a snapshot covering both targets. Then stop the reader and adopt
that exact snapshot with its v0.2 owner pins. No change of scope, trust root,
TUF floor or preview is allowed during adoption. The prior client had no
publication history, so this is the first independently pinned publication
baseline. No earlier receipt can be inferred. No implicit upgrade, downgrade,
repeated adoption or adoption of pending or blocked state.

```bash
# Restart with no bundle. All retained bytes are reverified.
"${manager[@]}" --catalog-config "$CONFIG"
# Next explicit refresh, after shutdown.
"${manager[@]}" --catalog-config "$NEXT_CONFIG" --catalog-bundle "$NEXT"
# Recover an interrupted or rejected refresh under the rules below.
"${manager[@]}" --catalog-config "$NEXT_CONFIG" --catalog-bundle "$NEXT" --catalog-recover
```

## Owner inspection and acquisition

With the reader stopped, reverify the committed snapshot. Use the actual
module ID and module version for exact selection.

```bash
inspect=(python -m rgd_module_manager.publications --prefix "$PREFIX" --catalog-config "$CONFIG")
"${inspect[@]}"
"${inspect[@]}" --select "$MODULE_ID" "$VERSION"
```

The local `openrgd.manager-publications.v0.2-candidate` report identifies
the preview scope, timestamp and published digests. It lists current states,
historical receipt digests and `selectable_as_published`. Exact selection
requires both a current reservation and a verified receipt. Unpublished,
missing, withdrawn or revoked keys fail selection. Inspection of the complete
history keeps withdrawals and revocations visible. A refusal returns exit 2
and no success bytes. Owner status describes a signed snapshot as of its
refresh. It cannot observe an unseen revocation.

The existing `planning.preview` request still produces a byte-identical
advisory lock for unchanged inputs. A paired configuration requires
`select_published` for **every** release in that lock, including dependencies,
before opening any wheel. Use the existing [source inbox and recheck commands](MOD-DIST-01D.md).
Each recheck repeats authentication, selection, proof checks and inspection.

The paired `openrgd.manager-artifact-assessment.v0.2-candidate` uses local
`source_kind=CATALOG_PUBLISHED`, `published_sha256`, `timestamp_sha256` and
per-release `publication_receipt_sha256`. A verified set reports
`publication_committed=true` for the Registry decisions and
`installation_eligibility=HOLD`. The original lock keeps
`publication_committed=false`. No change to preview-only assessments, RPC
source kinds, artifact addresses, installation requests, jobs or receipts.

## Persistence and recovery

One `.rgd-manager-catalog/state.json` stores the exact pair and four trusted
roles together. It uses the existing checksum, file sync, atomic replacement
and directory sync. Scope binds the paired profile to the same prefix,
root, host, catalog and ledger. A newer signature cannot remove a prior
receipt, replace the receipt prefix at an unchanged checkpoint or resurrect
a terminal release. A valid timestamp can advance before a later rejection.

| Observation | Action |
| --- | --- |
| Interrupted adoption | The old ready preview or complete paired state remains. Inspect the state version before retrying. No trust advancement occurs at this transition. |
| `ready` after lost acknowledgement | Reopen with matching pins, without replaying the update. A socket failure can follow a successful commit. |
| `pending` | Recover with the same configuration values and byte-identical complete update. The attempt includes the published target. |
| `blocked` | The last accepted pair and any advanced trusted TUF versions remain together. Supply corrected signed inputs and independent pins with explicit recovery. A newer signed view may be required. No serving fallback. |
| Missing state, corruption, lost pending inputs, mismatched scope or custody failure | Stop for owner review. Never delete or reset the enrolled directory to recover. |

Bundle and pin preflight precede refresh. An observed clock regression or
expiry disables publication selection for the session. Trusted local custody
and stable parent directories are assumed. Whole-store rollback, hostile
same-user writes, root rotation, key custody and power failure qualification
require independent controls. Process-exit tests cover software interruptions.

## Acceptance and service boundary

[Acceptance](../tests/test_published.py) uses the real Registry test ledger
and disposable keys. It admits a whole-tree wheel and an independently
rebuilt projected wheel at one checkpoint, exercises lost history, mixed
targets, adoption, process exits, restart, exact recheck and terminal states.
CI runs both interpreter modes on Python 3.10 and 3.12 with stock AF_UNIX
service and client processes. Only test harnesses import producer code.

[Core R04](https://github.com/OpenRGD/openrgd/blob/32fd3c2ac5d7766c9871ba10ed938806a41717f1/contracts/source-projection/v0.3.0/README.md)
reviews script classification and consumer mappings independently. For the
[Cognition request](https://github.com/OpenRGD/rgd-module-manager/pull/12#issuecomment-8233815446)
keep one wheel, explicit entry points, isolated target locks and
owner-provisioned configuration and secrets. Installation is established by
Manager receipts. The runtime owner controls explicit start, stop, health,
cleanup and rollback. Availability requires a current authenticated endpoint
and matching consumer contract, scope and generation. Authorization is a
separate current decision. No service is admitted by this catalog check.

**HOLD** production publication, wheel installation, activation and robot use.
Next evidence for installation includes complete package closure, verified
host compatibility and a separately approved plan for the existing installer.
