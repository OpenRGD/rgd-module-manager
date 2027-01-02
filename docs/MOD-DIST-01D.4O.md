# MOD-DIST-01D.4O · Application dependency trust and operational release admission

## Compatibility

Use [Core #110](https://github.com/OpenRGD/openrgd/pull/110) at `7862ff61f8665cb883d01d6a1a38841e2a43e381` and the [Registry #25 writer](https://github.com/OpenRGD/rgd-modules/pull/25) at `bc377df9cc9a17f7e097db744c29d938296b7dcb`. All other [4N](MOD-DIST-01D.4N.md) inputs, the paired catalog ABI, private inbox and command line stay unchanged. The Manager consumes the authenticated catalog and evidence locally with no Registry import, new signer, network lookup, installer or receipt store.

The 4M policy remains valid for offline review only. Its seven alternatives and the held file remain pending. A prior publication cannot be promoted in place. The owner must select the policy version explicitly and provide independent pins outside the delivery.

| Owner selection | Policy | Meaning |
| --- | --- | --- |
| `openrgd.manager-application-selection.v0.1-candidate` | `openrgd.application-release-policy.v0.1-candidate` | Offline candidate only |
| `openrgd.manager-application-selection.v0.2-candidate` | `openrgd.application-release-policy.v0.2-candidate` | Exact release admission under the selected authority |

For v0.2 retain all eight 4N fields and `grants_authority=false`. Add exactly `release_decision_sha256`, selected by the owner from the independent release review. Keep `decision_sha256` for the earlier candidate review and `policy_sha256` for the complete new policy. Use the same 23 files. The policy embeds the new decision. Never fill owner pins from the inbox. Missing, mixed or extra fields fail closed.

## Verification and limits

The existing acquisition and recheck paths require the current published pair and exact receipt. The Registry owns delegation, dual role commitments and original source replay. The consumer reconstructs the policy with the Core verifier, the independent decision pin, original resolution, both builder statements and all ten wheels. It compares release evidence under the existing catalog lock. Use the same trusted parents, single owner and quiescent inputs as 4N.

Only v0.2 can return `release_admission_verified=true`. The two v0.2 report types are `openrgd.manager-application-publication.v0.2-candidate` and `openrgd.manager-application-eligibility.v0.2-candidate`. The approval count covers the seven exact source/index alternatives for this release only. The Typer file remains present, opaque and ineligible for discovery or execution. Only annotated-doc has historical publisher evidence. Neither upstream build provenance nor full publisher coverage is claimed.

The test authority covers only `org.example.profile`. The proposed `org.openrgd.profile` 0.1.0 at [Profile #9](https://github.com/OpenRGD/rgd-profile/pull/9) remains unsigned. The [Registry evidence](https://github.com/OpenRGD/rgd-modules/actions/runs/53333991365/artifacts/18478869725) contains its unsigned proposal and both build materials. Before a live release, require actual publisher delegation, designated builders, independently verified statements, owner decisions and exact publication approvals from both roles. The test catalog and keys cannot satisfy those gates.

## Core companion receipt boundary

The Core requirement binds the exact source, version, inventory, wheel, policy and statement. The inventory for Core `2647c38320b3085a932a0c1eab3d9b1b3aa46e24` is `sha256:1ff98219182399bf23931965c19cb698ec3a79b0680e2481e109bf1a162d9fab` (104 files). The [Profile CI input](https://github.com/OpenRGD/rgd-profile/actions/runs/53277770256/artifacts/18457297183) can be used to compare that digest.

Call `application_eligibility.compare_companion` only with a private, quiescent site under reviewer control. Supply the original prefix, config, request, lock, v0.2 application selection, site and independently pinned 4K Registry review. This reopens the retained set without the inbox, measures the whole site through 4K/4L, checks the requirement and rechecks custody and freshness before returning. Pass `expected_observation_sha256` on replay to require an identical prior observation. Relocation, replacement, drift, blocked refresh, withdrawal or revocation require rejection or a new review. Historical publication receipts remain readable after controls.

`openrgd.manager-application-companion-observation.v0.1-candidate` binds the requirement and assessment to the release decision, publication receipt, deployment lock, host, prefix, environment, site and measured inventories. It contains no claim of installation ownership. Executable wrappers and runtime containment remain unverified. A fabricated direct_url.json is rejected.

Only a separately authorized InstallationEngine operation can issue the eventual receipt. Bind the approved plan, operation and durable JobJournal identity to the exact release and local measurements after a successful installation. Recovery must revalidate the current selection and measurements. An observation or historical receipt alone cannot authorize recovery, installation or execution. No new journal or self-issued VCS provenance is allowed.

The only positive outcome here is verified release admission in the selected trust domain. Installation eligibility, operation authority, execution and activation remain on hold.
