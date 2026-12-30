# MOD-DIST-01D · Authenticated artifact acquisition and installation eligibility

**Offline owner command.** The Manager can retain the complete wheel set
for one [authenticated preview](MOD-DIST-01C.1.md) and explain its installation
eligibility. A verified set is available for inspection. Every release in
the current preview is a reservation, so installation remains **HOLD**.

## Use

Run as the same unprivileged Linux owner on a stable private filesystem.
Stop the configured reader first. Open an already enrolled, ready catalog.
Use the exact Core and legacy inputs from [the catalog guide](MOD-DIST-01C.1.md)
and install the `preview` and `acquisition` extras in the review environment.
The owner command needs Core's `publication-trust/v0.1.0` and
`build-provenance/v0.1.0` on the Python path in addition to the five
consumer contract directories.

For projected builds, select the build-provenance directory from
[Core #90](https://github.com/OpenRGD/openrgd/tree/1d1dd2f4a8a3e9f28ada90943232cae03de122db/contracts/build-provenance).
Its v0.1.0 directory is identical to the existing Manager pin. Keep the
sibling v0.2.0 schema in place. The command checks its exact digest and
resolves references offline. No projection generator, Registry checkout,
Git store or signing key is needed by the acquisition process.

1. Save the exact Core `PlanRequest` and `DeploymentLock` as private files.
   For an ABI response use the `result.lock` object encoded with Core
   `encode_proposal`. Check its digest against `result.lock_sha256`. Use the
   same encoding for the original request. Whitespace changes affect the lock.
2. Use a separate owner-controlled inbox outside the prefix. For each
   release in `lock.releases`, create a directory named by the 64 lowercase
   hexadecimal digits of its wheel SHA-256. Supply exactly the five files
   below, obtained through the approved offline evidence exchange. The
   Registry owner determines whether they may be disclosed. Keep private
   builder inputs, credentials and keys out of this exchange.
3. Use absolute paths and owner-only directories (0700) and regular files
   (0600). A wheel can occupy up to 1 MiB. Each JSON input is bounded at
   64 KiB. The complete set including proofs is limited to 4 MiB.

| File in each directory | Required commitment |
| --- | --- |
| Exact `artifact.filename` | Signed artifact selector including size and SHA-256 |
| `proposal.json` | Original proposal binding the source claim, manifest and wheel |
| `policy.json` | Exact public builder policy including verification key, distinct from local planning policy |
| `envelope.json` | Builder DSSE attestation |
| `provenance.json` | Exact encoded Core build review selected by Registry |

```bash
review=(python -m rgd_module_manager.acquisition --prefix "$PREFIX"
        --catalog-config "$CONFIG" --request "$REQUEST" --lock "$LOCK")
"${review[@]}" --source "$INBOX"
# A later independent process can recheck the committed set without the inbox.
"${review[@]}" --recheck
```

Exit 0 means the command produced a verified assessment. Exit 2 rejects the
input or storage operation with no success report. A failed source import
never falls back to cached material. Use explicit recheck after an interrupted
or uncertain result. No service endpoint accepts a path or initiates this
command. The two-file module authoring process remains unchanged.

## Decision and responsibility

The local report is `openrgd.manager-artifact-assessment.v0.1-candidate`.
Keep it separate from the unchanged deployment lock, installation requests
and receipts. Never use stored reports to authorize subsequent work.

| Check | Evidence and consequence |
| --- | --- |
| Current selection | Reopen the prior TUF cache and target under the prefix lock. Recompute the full graph with the current owner policy, host and original request. Require the exact lock before reading any wheel. A stale digest, changed policy, expired metadata, failed refresh, withdrawal or revocation blocks reuse. |
| Wheel and proofs | Use Core's `verify_preview_artifact`, then require the four signed proof digests. Verify the DSSE signature with the catalog-bound key, the reviewed statement digest, release, source and wheel subject. The projected profile also binds the projection, policy and materials. |
| Static inspection | Use Core's bounded archive and wheel inspection routines on the in-memory bytes. Verify the embedded manifest, descriptors, entry point, RECORD and original inspection digest. The Manager never unpacks to an import path or invokes the provider. |
| Compatibility | Compare `Requires-Python` with the exact declared host interpreter. Report missing or mismatched constraints. Count all declared package requirements conservatively, without fetching or evaluating markers. Report dynamic and external requirements. Full host compatibility and package resolution remain unverified. |
| Local custody | Require one exact directory per release. Stage a complete set, flush, read back and use the existing Manager writer lock and atomic no-replace helper. Recheck retained bytes. The stable address is `$PREFIX/.rgd-manager-artifacts/<lock-hex>/<wheel-hex>/`. Existing sets are never overwritten. |
| Eligibility | `acquisition=VERIFIED` and `installation_eligibility=HOLD` can coexist. This preview has no committed publication. Its advisory plan cannot enter `openrgd-install/1`, which only accepts the qualified legacy Calibration path. No execution, recovery job, installation approval or activation is inferred. |

Catalog time and ownership assumptions apply. The snapshot is current only
as of the latest explicit refresh. An offline reader cannot observe a newer
unpublished local disposition. Committed or orphaned bytes may remain after
a crash, expiry or revocation. Only the exact committed directory is read,
and only after renewed checks. Corruption requires owner investigation.
No automatic deletion, retry, repair or rollback is performed.

Registry retains responsibility for publisher delegation, source verification,
independent build review, builder separation, reservation, publication and
current disposition. A local signature check ties the package to the reviewed
builder key. Independent builder custody and replay of the actual build are
outside this command. No source tree or private ledger is consumed.

A positive install decision needs a versioned published-release contract,
a verified offline dependency closure and host profile, and a separately
approved plan for the existing InstallationEngine and JobJournal. Service
startup, resource admission and hardware access remain separate decisions.
No exemption for Cognition or PERIPH is implied.

## Verification

Run the [acquisition checks](../scripts/check_acquisition.sh) with the
[workflow checkouts and tool wheels](../.github/workflows/ci.yml). Tests
combine the real pinned Registry reservation fixture with a Core-generated
two-file example, test signatures and a synthetic two-release snapshot.
Only the test harness builds wheels. CLI subprocesses run with consumer
imports alone. The tests cover input substitution, updated hashes around
an invalid signature, missing or surplus inputs, lock drift, concurrent
ownership, partial writes, missing acknowledgement, expiry and disposition
changes. The CI examples are disposable.

For local replay of the separate original 01C evidence, substitute
`--evidence /absolute/path/to/evidence` for the final tool-wheel directory.
The dedicated two-release test binds that capture to its original catalog
digest and uses fresh test metadata for the combination. It does not extend
the lifetime of the archived signatures. Never use test inputs as production
trust anchors.
