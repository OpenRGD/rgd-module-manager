# MOD-DIST-01D.3 · Package dependency closure and host compatibility

**Offline owner review. Installation and activation remain on HOLD.** Use
the exact [published catalog and acquisition inputs](MOD-DIST-01D.2.md).
The Manager checks each module's Python dependencies in isolation on the
target interpreter. It reads no installed package inventory, fetches no
artifacts and never imports or starts the submitted software.

## Inputs and operation

1. Use the existing [consumer paths](../scripts/check_published.sh), the
   unprivileged Linux owner and a ready paired store. Acquire the complete
   set first. Run the review with the target CPython interpreter from a
   trusted directory. Keep submitted files outside the import path.
2. Select the local host ID independently. Require the exact OS, machine
   architecture, three-part Python version and supported wheel tag from
   Core's HostContext. This profile covers final CPython on Linux and
   `py3-none-any`. A host ID match does not attest physical identity.
3. For **each release in the plan**, including module dependencies, select
   the artifact digest, an independently reviewed runtime lock digest and
   an absolute private directory containing only `runtime.lock` and the
   exact dependency wheels. Use `sha256:` plus 64 lowercase hex digits.
   Protect these selections independently of the submitted files. The
   Registry receipt covers the module artifact. The operator owns the
   runtime pins and the provenance review for third-party packages.
4. Stop the previous reader before taking the existing exclusive prefix
   lock. Use the original request and advisory deployment lock unchanged.
   Pass one `--runtime` triple per release in any order.

```bash
python -m rgd_module_manager.package_closure \
  --prefix "$PREFIX" --catalog-config "$CONFIG" \
  --request "$REQUEST" --lock "$LOCK" --host-id "$HOST_ID" \
  --runtime "$ARTIFACT_SHA256" "$RUNTIME_LOCK_SHA256" "$PRIVATE_DIRECTORY"
```

The [Core R04 runtime lock](https://github.com/OpenRGD/openrgd/blob/32fd3c2ac5d7766c9871ba10ed938806a41717f1/contracts/source-projection/v0.3.0/service.py)
uses one ASCII `name==version --hash=sha256:<64 lowercase hex digits>`
per dependency. Include the transitive set selected for this target.
Use a comment line such as `# No runtime dependencies` for the empty set.
Blank lines and lines beginning with `#` are ignored. The digest covers
the original bytes including line endings. The published root wheel stays
in Manager custody. Do not list it again. Each dependency filename uses
the normalized lowercase name with underscores, the exact version and
`-py3-none-any.whl`. A dependency directory can be removed after the
review. A fresh review needs all its bytes again.

## What a successful review establishes

- The [acquisition reader](../src/rgd_module_manager/acquisition.py) reopens
  the paired catalog and rechecks the exact lock, each publication receipt,
  disposition, retained bytes, inspection and signed builder evidence. The
  same catalog lock covers the full walk through the last freshness check.
  A preview alone, stale lock, expired catalog, withdrawal, revocation or
  incomplete refresh cannot produce a positive report. Offline visibility
  ends at the last accepted signed refresh.
- The [runtime checker](../src/rgd_module_manager/runtime_lock.py) reuses
  Core's bounded archive, header and RECORD checks. It compares filename,
  metadata identity, wheel tags and Requires-Python. It evaluates
  Requires-Dist markers for the local interpreter with no extras enabled.
  Every active edge must match the one selected version, even on revisits.
  All pinned packages must be reachable. Separate modules may require
  different versions. The report assumes a separate environment per module.
- Missing Python declarations, dynamic or external requirements, direct
  URLs, requested extras, unsupported tags, native artifacts and overlapping
  top-level imports fail closed. Use private 0700 directories and single-link
  0600 files. The existing stable-parent and trusted local owner assumptions
  apply. The limit per runtime is 32 dependency pins, 1 MiB per wheel and
  4 MiB including the root. The report is bounded to 65,536 bytes.

Exit 0 emits [openrgd.manager-package-closure.v0.1-candidate](../src/rgd_module_manager/package_closure.py).
Exit 2 on verification failure emits a fixed diagnostic and no success
report. The result binds the acquisition digest, deployment lock, host
context, marker environment, publication and timestamp, release receipts,
runtime locks and exact package inventory. No evidence is cached as an
authorization. Recheck after changes to the interpreter, inputs or catalog.

`host_compatibility_verified` covers the named pure Python profile only.
`package_dependencies_resolved` covers declared runtime metadata and bytes.
Neither tests provider behavior, establishes package provenance, measures
resource budgets nor verifies native ABI support. The original acquisition
report and preview lock keep their existing flags. The installation reader
rejects this report. A separately authorized wheel operation through the
existing InstallationEngine and JobJournal is still required.

## Acceptance and service boundary

[Acceptance](../tests/test_package_closure.py) uses the existing Registry
test ledger and two independently built wheels. It adds runtime declarations
to the disposable whole-tree source before Git capture and signing. The
projected source keeps its empty dependencies. On Python 3.12 the active
test dependency is `build`, with real `packaging` and `pyproject-hooks`
wheels already present in CI. Python 3.10 selects a different marker branch.
These packages are inert test inputs. Neither the service ABI nor the
two-file authoring recipe changes.

[Core R04](https://github.com/OpenRGD/openrgd/tree/32fd3c2ac5d7766c9871ba10ed938806a41717f1/contracts/source-projection/v0.3.0)
retains script and EXT mapping. No R04 runtime import or SDK is needed.
The PERIPH lock includes native `rpds-py`. Its service remains outside this
profile. [Cognition C.1](https://github.com/OpenRGD/rgd-cognition/issues/2#issuecomment-8235239576)
can converge one package independently. C.6 still requires publication,
the applicable target profile, authorized installation, supervision and
authenticated consumer acceptance. No inference, hardware or robot access.
