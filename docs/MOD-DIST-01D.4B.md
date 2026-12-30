# MOD-DIST-01D.4B · Dependency provenance and producer release admission

**Owner-only offline review. Installation, execution and activation remain on hold.**

Use [Core #97](https://github.com/OpenRGD/openrgd/tree/549d802b2bbdccb3083eaa8b279f75ae3efdb014/contracts/publication-trust/v0.3.0)
and [Registry #15](https://github.com/OpenRGD/rgd-modules/blob/ece616352209ee1f9f64f92ffa098260dbf3803c/docs/MOD-DIST-01D.4B.md)
with the existing paired catalog and [D.4A host review](MOD-DIST-01D.4A.md).
The [implementation](../src/rgd_module_manager/target_review.py) keeps the
same verification context through the final freshness check. The Manager
never signs, reserves, resolves packages or contacts PyPI.

## Run an independent check

Prepare the trusted CPython 3.12 Linux x86-64 review environment with Core's
`review-tools.cp312.lock`. Add Core's `publication-trust/v0.3.0` to the
D.4A consumer import paths, without adding Registry tools or producer source.
Use the same D.4A CLI and append `--verify-publishers`. Keep the local
interpreter, host ID, exact extension inspection pins and one runtime
directory per root. Every runtime needs these extra private files.

| Path inside each D.4A runtime directory | Owner input |
| --- | --- |
| `origin/owner-policy.json` | Exact approved publisher policy, including all target selections. Supply its independently trusted digest as the second value of `--runtime`. |
| `origin/producer.lock` | Original producer bytes, including the root row when the producer pinned it. Keep the separately projected dependency-only `runtime.lock` beside `evidence.json`. |
| `origin/<original-wheel-filename>.json` | One complete pinned PyPI provenance object per dependency. An empty set has no such files. |

Keep directories private and files regular, single-link and owner-only.
The Manager enumerates exact inputs, verifies the release-policy digest in
the current authenticated receipt, checks the complete set of target digests,
then independently verifies the selected producer lock, actual wheels, signed
subjects and publisher identities. Files are read in place. There is no
second cache, trust bootstrap, journal, installer or Console API.

The explicit mode returns `openrgd.manager-target-review.v0.2-candidate`.
`verified_publishers` counts verified dependency wheels across releases.
`dependency_publishers_verified` requires a nonempty set and complete
coverage. Empty sets convey no publisher claim. The original D.4A mode
never emits this positive claim. Missing files, stale or revoked releases,
substitution or a missing verifier fail closed with no successful report.
No fallback to hash-only review occurs within a publisher verification request.

## What passed and what remains

[The integration test](../tests/publisher_replay.py) reuses the two admitted
test roots and the actual six dependency wheels from the D.4 replay.
One root includes the native dependency and the other has no dependencies.
It exercises real producer locks, Registry approval with disposable TUF keys,
paired acquisition, independent offline verification after reopening, exact
inventory, policy and proof changes, withdrawal and revocation. Test root
approval conveys no authority for a different root with the same dependencies.

The [producer evidence](https://github.com/OpenRGD/rgd-modules/blob/ece616352209ee1f9f64f92ffa098260dbf3803c/docs/MOD-DIST-01D.4B.md)
records the following independent decisions.

* PERIPH main has 8 matching runtime hashes and 5 verified publisher
  signatures. Missing attestations, explicit script mapping, supported
  service build custody and release reservation block admission.
* Cognition #43 Foundation has one exact locally reproduced root and
  6 verified dependency publishers for the CPython 3.10 target. This
  is a static producer review on the 3.12 verifier. Knowledge, provider
  access, models, root build authority and release admission remain open.

PyPI publish evidence establishes publisher identity for exact bytes.
Dependency build provenance, isolated environment acceptance and native
execution remain unverified. A real release still needs the producer's
authenticated root and the existing independent Registry decision. Any
later installation must use InstallationEngine and JobJournal with an
explicitly approved operation. Runtime owners retain activation authority.
