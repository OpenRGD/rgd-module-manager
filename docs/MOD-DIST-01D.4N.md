# MOD-DIST-01D.4N — Authenticated application acquisition

The existing Manager acquisition command accepts one complete, offline application. It imports the application, Core companion, third-party wheels and public evidence together under the deployment lock. The only supported selection is the [4M](MOD-DIST-01D.4M.md) Profile #9 candidate. The existing CLI, installation and execution profiles cannot consume this assessment.

## Inputs and ownership

Use the paired catalog and independent selection from [4M](MOD-DIST-01D.4M.md), the original private PlanRequest and the exact advisory DeploymentLock from [acquisition](MOD-DIST-01D.md). Planning a preview does not qualify it for acquisition. The active pair must select the publication for the single requested module. No resolver, registry client, importer or build process runs on submitted code.

- Core [#109](https://github.com/OpenRGD/openrgd/pull/109) at `e655f78a707c26e6ef288b366f224de97cc26dbb` supplies the application profile and paired builder verification. Retain the publication contract from `a6829a7341213568519210a4ebfd3ae0a0f14f02` and the selected sibling contract paths in the [workflow](../.github/workflows/application-admission.yml).
- Registry [#24](https://github.com/OpenRGD/rgd-modules/pull/24) at `65e7ea654810f3a1647f1f56707e316869ff07ce` owns the offline publication decision. The consumer requires no Registry code, signing keys or Git stores.
- The owner provisions a physical base CPython executable and digest, a host ID and a private selection file outside the prefix and inbox. Use the same unprivileged Linux owner and stable protected parents as the catalog. Treat the configuration, pins, interpreter and verifier as trusted inputs. Keep the inbox outside import paths. Exclude concurrent non-cooperating writers and stop the catalog reader.
- The selection file is one closed JSON object. Set `schema_version` to `openrgd.manager-application-selection.v0.1-candidate` and `grants_authority` to false. Include the eight fields of [4M Selection](../src/rgd_module_manager/application_publication.py) at the top level. These are `module_id`, `module_version`, `namespace`, `receipt_sha256`, `policy_sha256`, `decision_sha256`, `application_policy_sha256` and `companion_policy_sha256`. Pin the publication receipt, release policy, owner decision and both public builder policies independently of the delivery. Use `sha256:` followed by 64 lowercase hex digits.

## Private exchange

Create a single directory in the inbox named by the 64 hex digits of the root wheel digest. Use directories with mode 0700 and single-link regular files with mode 0600. Place exactly the following inputs there.

| Relative name | Exact retained inputs |
| --- | --- |
| `manifest.json`, `descriptor.json` | Passive declaration and the sole logical descriptor `extensions/on-demand.json` |
| `release-policy.json`, `decision.json`, `resolution.json` | 4M policy, candidate decision and selected source dispositions |
| `selection.json`, `materials.json`, `producer-materials.json`, `requirements.lock` | Original Core selection, payload review, producer materials and ten-wheel distribution lock |
| `application.policy`, `application.attestation`, `companion.policy`, `companion.attestation` | Both public verification policies and both DSSE envelopes |
| `wheelhouse/` | All ten original wheel basenames, including the root and Core |

The selection and materials digests come from Manager 4K. Verify them before interpreting package names. Each metadata file is limited to 64 KiB. Only the exact Core-selected large pure wheel can exceed 1 MiB. Pygments 2.20.0 must be exactly 1,231,151 bytes and match its digest. All inputs together remain limited to 4 MiB. Core replays RECORD, tags, inventory and active dependency checks. The held Typer document stays opaque inside its wheel.

## Import and recovery

Use a CPython 3.12 reviewer with the pinned Core review tools and the consumer path from the workflow. The target probe uses the separately pinned empty CPython 3.10.22 environment on Linux x86-64. No wheel is installed or put on its import path.

```bash
review=(python -B -m rgd_module_manager.acquisition
  --prefix "$PREFIX" --catalog-config "$CONFIG" --request "$REQUEST" --lock "$LOCK"
  --isolated-application "$TARGET_PYTHON" --interpreter-sha256 "$INTERPRETER_SHA256"
  --host-id "$HOST_ID" --application-selection "$OWNER_PINS")
"${review[@]}" --source "$INBOX"
# A new owner process can now verify the retained set without the inbox.
"${review[@]}" --recheck
```

The catalog lock covers current selection, 4M proof replay, target verification and the existing no-replace writer. Storage remains `.rgd-manager-artifacts/<deployment-lock-hex>`. The original request, deployment lock, configuration and destination are checked again before custody. Exit 2 returns no positive report. After an uncertain write, recheck first. An invalid input never substitutes a prior set. A corrupt retained set is never silently replaced. A blocked refresh, expiration, withdrawal or revocation blocks selection even when the bytes and historical receipt remain available.

## Decision

Exit 0 returns `openrgd.manager-application-eligibility.v0.1-candidate`. The report binds the prefix, interpreter, target, planning context, publication, receipt and complete inventory. The deployment lock and package lock have separate digests. `candidate_plan_eligible=true` permits technical comparison of a future plan only. The empty environment probe cannot attest host identity or prove runtime containment.

**Installation remains HOLD.** The offline approval grants no operational authority. Seven alternative source decisions and the Typer disposition are pending. Operational builders, delegation, a trusted companion receipt and an authorized application operation remain outstanding. The assessment has `isolated_plan_eligible=false` and cannot become an installation request, approval or receipt. Any future operation must revalidate the evidence in InstallationEngine and use JobJournal. No service endpoint, launcher, activation or interactive permission is added.

The [acceptance suite](../tests/application_acquisition.py) exercises the real ten wheels with disposable keys and `org.example.profile`. The proposed `org.openrgd.profile` identity remains unsigned. The older 4K/4L checks use a separate disposable test site only.
