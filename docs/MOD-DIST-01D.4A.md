# MOD-DIST-01D.4A · Target-specific dependency evidence and native wheel contract

**Candidate for offline review. Installation, execution and activation remain on hold.**

[Core #95](https://github.com/OpenRGD/openrgd/tree/bc9126e4a1f6b3db5a44429b807c7d71c9e067c9/contracts/publication-trust/v0.2.0)
owns the shared wheel reader, exact-target evidence and release policy schemas.
[Registry #14](https://github.com/OpenRGD/rgd-modules/blob/d41f3f0f5f923303cf9f2c4e8914ee5d5287d994/docs/MOD-DIST-01D.4A.md)
replays all selections and binds their digests to one admission through the
[Core #92](https://github.com/OpenRGD/openrgd/tree/a6829a7341213568519210a4ebfd3ae0a0f14f02/contracts/release-admission/v0.2.0)
publication approval. Current disposition, signed catalog pairing and
[Manager custody](MOD-DIST-01D.2.md) take precedence over retained files.

## Producer to consumer

1. Keep direct pins in the project's `pyproject.toml`. Build a pure root
   wheel and supply a directory containing exactly the selected runtime
   dependency wheels for each target. The Core CLI can derive a proposed
   lock and then generate evidence for the producer-reviewed lock. Retain
   the original wheel filenames, bytes and any existing owner lock. Do not
   add build tools or package-manager configuration to the runtime set.
2. Registry reviews each selection independently before the existing signed
   publication decision. The decision binds the full set of selectable
   targets. A legacy publication cannot acquire new authority from extra files.
3. Manager rechecks the [acquired root](MOD-DIST-01D.md) and its current
   receipt under the existing catalog lock. The public assessment still
   exposes only the receipt digest. The new owner-only CLI checks the
   interpreter and owner pins, selects one exact policy row, replays the
   corresponding evidence, checks local tags and enforces the explicit
   extension digest set. The [D.3 pure profile](MOD-DIST-01D.3.md) remains
   available unchanged. There is no automatic transition between profiles.

## Offline owner review

Use the published consumer paths from [the test driver](../scripts/check_published.sh)
plus `contracts/publication-trust/v0.2.0` from the exact Core #95 revision.
Keep the trusted review tooling separate from the wheel inputs. Native
inspection uses the hash-pinned pyelftools 0.32 reader from that contract
and packaging 25.0. No Registry writer or producer source is on the
consumer import path.

For each acquired artifact use a private absolute directory containing
`release-policy.json`, `evidence.json`, `runtime.lock` and the selected wheels.
Use the same stable parent and same-UID custody assumptions as catalog
acquisition. Directories must be private and files must be private, regular,
single-link files owned by that UID. Supply the pins from independent owner
configuration. Never derive allowed hashes from an unverified submission.

```bash
python -B -m rgd_module_manager.target_review \
  --prefix "$PREFIX" --catalog-config "$CONFIG" --request "$REQUEST" --lock "$PREVIEW_LOCK" \
  --host-id "$HOST_ID" --interpreter-sha256 "$INTERPRETER_SHA256" \
  --runtime "$ROOT_SHA256" "$OWNER_POLICY_SHA256" "$DIRECTORY" \
  --review-extension-sha256 "$EXTENSION_SHA256"
```

All digests use `sha256:` and 64 lowercase hex characters. Repeat `--runtime`
once per root. Repeat `--review-extension-sha256` once per distinct authorized
**inspection** digest of the embedded ELF bytes. Omit it for pure sets.
The owner policy pin identifies the underlying owner policy bytes. The
release policy envelope has a separate digest in the authenticated receipt.
The host context's existing pure tag describes the root. Dependency checks
also require the actual local Linux x86-64 CPython patch, SOABI, compatible
wheel tags, executable digest and glibc >= 2.17. A digest of the executable
does not attest the interpreter installation, dynamic loader or linked libraries.

Successful output is `openrgd.manager-target-review.v0.1-candidate` with
`target_evidence_verified=true`, `installable=false`, `grants_authority=false`
and `activation=HOLD`. Refusal returns status 2 and no report. A successful
report cannot be submitted as an installation plan. This CLI does not write
a second journal, persist dependency bytes, execute the extension, start a
service or change the Console ABI.

## Acceptance and remaining decisions

The [D.4 replay](MOD-DIST-01D.4.md) supplies the actual wheels. The
[new tests](../tests/test_target_review.py) use those inputs twice.

| Input | Result under review |
| --- | --- |
| PERIPH main `7741790b65da1ebbd3ee1127162ab98bc89e4300` | 8 owner-pinned dependencies at 3.12.16 including the two compressed pure tags. Root refused at 3.10.22. The lab extension independently exceeds the member limit. |
| Cognition #25 and #41 | 6 observed dependency wheels each at 3.12.16 and 3.10.22. Same root filename and version, distinct hashes and evidence. Cross-replay fails. The sample lock is test evidence only. |
| Mixed dependency sets | The Cognition set omits a PERIPH requirement. Substitution of only its jsonschema wheel violates the direct PERIPH version pin. |
| Published integration | The existing disposable whole-tree root declares the Cognition jsonschema pin. The second projected root has no dependencies. Both pass through actual provenance, Registry review, signed paired read, acquisition and a separate consumer process. A change to any input, withdrawal or revocation blocks the result. |

To reproduce with the D.4 driver, set `RGD_TARGET_CORE` to the Core #95
checkout, `RGD_TARGET_REGISTRY` to Registry #14, `RGD_TARGET_UPSTREAM` to
the Manager test inputs and `RGD_TOOL_WHEELS` to the pinned build tools.
The workflow exercises 3.12. The additional 3.10 lab run takes the reviewed
PERIPH 3.12 wheel as the fifth argument and expects refusal.

Neither PERIPH nor Cognition was published in this exercise. Before a real
service decision, require authenticated producer and dependency origin,
a single converged Cognition source with owner locks, and independent
admission of the service root. The narrow license comparison in Core
does not relax existing root admission. [Core R04](https://github.com/OpenRGD/openrgd/tree/32fd3c2ac5d7766c9871ba10ed938806a41717f1/contracts/source-projection/v0.3.0)
remains a separate static service profile. Execution requires independent
host and isolation acceptance, an exact authorized operation and recovery
through InstallationEngine and JobJournal. Runtime owners retain start,
health, stop, data access, provider policy and hardware custody.
