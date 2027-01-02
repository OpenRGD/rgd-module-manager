# MOD-DIST-01D.4M · Authenticated application consumption

The optional owner entry point `rgd_module_manager.application_publication.inspect` reuses `catalog.provision` with the existing paired configuration and private prefix. Select an exact module version from the current signed catalog. The selected policy belongs to the offline application profile. The published wheel is still subject to separate installation and runtime decisions.

## Inputs

- Pin Core #109 at `e655f78a707c26e6ef288b366f224de97cc26dbb` and the existing published pair at `a6829a7341213568519210a4ebfd3ae0a0f14f02`. The test producer uses Registry #24 at `65e7ea654810f3a1647f1f56707e316869ff07ce` with #22 as the pinned owner verifier. The consumer imports only shared contracts and Manager code.
- Owner-provision a `Selection` with the exact key, namespace, receipt digest, approved policy digest, candidate decision digest and two independent builder policy pins. Maintain those independently of the delivered evidence. The test harness keeps a private, disposable selection file outside all bundles.
- Provide the original manifest and descriptors, application evidence, producer and lock, ten wheel archives, decision and resolution bytes, policy bytes and both builder envelopes. The current supported evidence selection remains the 4K Profile #9 closure and 4L source resolution.

## Observations

| Catalog state | Retained receipt | Current application selection |
| --- | --- | --- |
| Reserved | Absent | Refused |
| Published offline | Present | Verified candidate only |
| Withdrawn | Preserved | Refused |
| Revoked | Preserved | Refused |

Each read holds the existing prefix lock. It reauthenticates the retained preview and publication, checks current selection, replays both statements against their pinned policies and rebuilds the exact application release policy. It verifies the decision and checks the session clock again before returning. Registry owns the delegation checks and original source replay. A missing file, altered statement or changed pin cannot trigger a fallback to an earlier view or CLI profile.

The result `openrgd.manager-application-publication.v0.1-candidate` carries the receipt and proof digests, operational approval false and installation eligibility HOLD. It never writes a module, creates a job or issues a CoreAdapter receipt. Enrollment, refresh, terminal controls and recovery remain with the existing catalog store. There is no HTTP or Console route in this change.

## Acceptance

The workflow uses temporary keys and org.example.profile. It reads all four authenticated states in new processes after removing the input bundle, checks stale rollback, misbound catalog and evidence substitutions, and reruns the original installed-file tests. Production ownership, release approval, installed dependency receipts and interactive execution remain separate.
