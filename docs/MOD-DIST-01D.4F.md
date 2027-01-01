# MOD-DIST-01D.4F · Authenticated CLI acquisition and isolated installation eligibility

The Manager can retain one published on-demand CLI set and assess it for
**isolated installation planning**. A successful assessment still reports
`installation_eligibility=HOLD`, `installable=false`, `grants_authority=false`
and `activation=HOLD`. The separate [D.4G owner operation](MOD-DIST-01D.4G.md) rechecks the full evidence and requires an approved installation plan.
The assessment cannot be submitted as an install request or approval.

## Boundaries and exact inputs

| Owner | Pinned input and responsibility |
| --- | --- |
| [Core #92](https://github.com/OpenRGD/openrgd/tree/a6829a7341213568519210a4ebfd3ae0a0f14f02/contracts/release-admission/v0.2.0) | Paired published catalog, immutable receipts and current disposition |
| [Core #93](https://github.com/OpenRGD/openrgd/tree/32fd3c2ac5d7766c9871ba10ed938806a41717f1/contracts/source-projection/v0.3.0) | R04 script mapping and entry point |
| [Core #100](https://github.com/OpenRGD/openrgd/blob/a1066436aec8e2efc3dc328261d2fb3052c77329/contracts/build-provenance/v0.3.0/ON_DEMAND_CLI.md) | D.4A/B exact target and publisher proofs, D.4C builder statement, D.4D external CLI declaration |
| [Registry #18](https://github.com/OpenRGD/rgd-modules/blob/a8cca7b85eed8acd8d6aae03ed905036b11e0439/docs/MOD-DIST-01D.4E.md) | Source review, rebuild, publisher consent, Registry approval and signed output |
| [Manager #17](https://github.com/OpenRGD/rgd-module-manager/tree/06cf7e7976e820d025a095ea3e5fbc5beb52e1a1) | Existing private prefix, advisory lock, artifact custody, dependency and host review |
| [COG #43](https://github.com/OpenRGD/rgd-cognition/tree/c0a1f4aea9db3a890079e2c3b3014c50870d33ad) | Foundation CPython 3.10.22 Linux x86-64 acceptance input only |

The consumer trusts the authenticated Registry pair for the publication
decision. It does not sign targets, independently grant publisher authority,
access Git or repeat the build. It rechecks the exact builder DSSE and
materials, external declaration, single `console_scripts` entry, full
dependency closure, publisher identities and native inspection policy.
GitHub workflow status, a CI archive and a saved assessment cannot replace
a current receipt. Offline visibility ends at the last accepted refresh.

## Private exchange

Start with the paired enrollment from [D.2](MOD-DIST-01D.2.md). Use the same
unprivileged Linux owner, stable trusted parent directories, protected
prefix and exclusive catalog access. Keep the submitted set outside the
prefix and all import paths. Use 0700 directories and single-link regular
0600 files. The [D.1 acquisition limits](MOD-DIST-01D.md) apply to the
entire set, including metadata and dependency wheels. Every selected key
must be published, currently selectable and use this profile.

Under each root wheel SHA-256 directory (64 lowercase hex digits) supply
the original wheel basename and the following files. Retain the exact
bytes approved by the publisher and Registry.

| Relative name | Contents |
| --- | --- |
| `proposal.json`, `policy.json`, `envelope.json`, `provenance.json` | D.4D proposal, public builder policy, DSSE and Registry CLI build review |
| `manifest.json`, `extension.json` | Original external module manifest and its sole passive EXT. The logical descriptor path is never opened. |
| `mapping.json`, `materials.json`, `builder-review.json` | Core CLI binding, exact signed D.4C materials and canonical builder review |
| `runtime/` | D.4A `release-policy.json`, `evidence.json`, `runtime.lock` and all dependency wheels under their original basenames |
| `runtime/origin/` | D.4B `owner-policy.json`, `producer.lock` and one `<dependency-wheel-filename>.json` per dependency in Core's canonical encoding |

The explicit profile requires the exact canonical PyPI proof bytes used by
Core's [review preparation](https://github.com/OpenRGD/openrgd/blob/a1066436aec8e2efc3dc328261d2fb3052c77329/contracts/publication-trust/v0.3.0/reviews/prepare.py).
The one-target owner policy must bind the approved builder review. No
supplementary files, automatic repair, source build or legacy fallback.

## Run and recheck

Use a trusted CPython 3.12 verifier with Core's pinned review tools, packaging
25.0 and pyelftools 0.32. Use the `PAIRED_CONSUMER` paths from the
[driver](../scripts/check_cli_distribution.sh). Keep the Registry writer,
test helpers and producer source out of the consumer. Provision the host ID,
absolute physical path to a trusted base CPython executable and its SHA-256,
each root and owner-policy digest, and the precise set of permitted native
extension digests independently. Use `sha256:` followed by 64 lowercase hex
digits. Repeat `--cli-policy` for each root and `--review-extension-sha256`
for each distinct permitted extension. Omit the latter for a pure set.

```bash
review=(python -B -m rgd_module_manager.acquisition
  --prefix "$PREFIX" --catalog-config "$CONFIG" --request "$REQUEST" --lock "$LOCK"
  --isolated-cli "$TARGET_PYTHON" --host-id "$HOST_ID"
  --interpreter-sha256 "$INTERPRETER_SHA256"
  --cli-policy "$ROOT_SHA256" "$OWNER_POLICY_SHA256"
  --review-extension-sha256 "$ELF_SHA256")
"${review[@]}" --source "$INBOX"
"${review[@]}" --recheck
```

The [verifier](../src/rgd_module_manager/cli_eligibility.py) hashes the
trusted executable before and after the probe. It creates a disposable
empty venv without pip and checks isolated paths, site visibility, package
absence, exact Python patch, SOABI, machine, glibc and supported tags.
The target probe uses only the interpreter and the trusted packaging
reader. No submitted wheel or native extension is imported. A venv alone
does not establish process containment or safe native execution.

On success the original [acquisition writer](../src/rgd_module_manager/acquisition.py)
commits the complete inert set under the deployment lock digest in
`.rgd-manager-artifacts`. Recheck reads this set without the inbox and
repeats all checks. A failed import never falls back to retained bytes.
After an uncertain commit, recheck first. A blocked or expired catalog,
withdrawal, revocation, altered input or existing installation denies a
fresh plan. Retained bytes and receipt history do not override disposition.

`openrgd.manager-cli-eligibility.v0.1-candidate` binds each proposed
environment key to the prefix, exact host context, interpreter observation,
release, receipt, mapping, dependency evidence and extension pins. The
report binds the catalog, timestamp, lock and planning policy. Exit 0 with
`isolated_plan_eligible=true` qualifies these inputs for a future plan.
The general host compatibility flag stays false because the probe covers
an empty environment only. Exit 2 yields no positive report.

## Acceptance and remaining work

[Integration tests](../tests/cli_acquisition.py) use disposable Registry
and builder authority under `org.example.cli`. The [Foundation archive](https://github.com/OpenRGD/rgd-cognition/actions/runs/52863668656/artifacts/18288185978)
and independent rebuild agree on the 268,884-byte wheel
`ee24d0b0d32dda5c3fa1a95da007abaaa03e8b12560a7a757941627706b3e742`.
The producer lock `3980049dc0024fcb32edfc1fa4674e04b1181002e4dc744d3c2cb95da326a67f`
covers seven wheels. Six publisher attestations and one static native
inspection are required. The hosted replay reconstructs the report from
pinned inputs. It uses its own runner inventory and disposable signatures.

The [COG decision](https://github.com/OpenRGD/rgd-cognition/issues/2#issuecomment-8289501341)
remains independent. A real release needs the producer designation, trusted
builder, reservation and D.4E approvals. The owner operation must revalidate
all inputs under InstallationEngine, bind the exact destination and effects
to human approval, and preserve idempotency, interruption recovery and
receipts through JobJournal. Startup, provider access and robot operations
remain separate. No change to the Console or service ABI.
