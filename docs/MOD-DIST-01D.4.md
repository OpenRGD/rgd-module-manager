# MOD-DIST-01D.4 · Native dependency and isolated runtime admission review

30 December 2026 · Manager owner review · **HOLD installation and activation**

**ACCEPT** an isolated interpreter environment for each approved module release
and target. **CHANGE** the shared evidence for runtime dependencies before
admitting native wheels. Keep the existing pure Python profile intact.
This review adds measurements and a test replay only. It issues no admission,
runtime lock, installation plan, supervisor grant or public API.

Authors can keep standard Python packaging and declare the scripts and
direct dependencies once. Build tooling can derive candidate target sets.
The producer reviews each set before publication. Keep the same path for
external modules, without prescribing a Manager client or a mandatory SDK.

## Scope and prior decisions

| Input | Boundary reused |
| --- | --- |
| [Manager #14](https://github.com/OpenRGD/rgd-module-manager/tree/cea44a9392c6310eea9c73a14df64ecb7eebfbd3) on [#13](https://github.com/OpenRGD/rgd-module-manager/tree/c0e286449fef16cbb90ebd943faefb0a0a67232e) | [Per-release closure](MOD-DIST-01D.3.md) and [paired catalog](MOD-DIST-01D.2.md). Acquisition, advisory planning, CLI and service behavior are unchanged. |
| [Core #92](https://github.com/OpenRGD/openrgd/tree/a6829a7341213568519210a4ebfd3ae0a0f14f02/contracts) and [Registry #13](https://github.com/OpenRGD/rgd-modules/tree/d4eeae581153ec828acdbb2f6b16ec8c9f443e09) | Retain the publication ledger, receipts and current disposition. The root artifact receipt does not attest the origin of external dependency wheels. |
| [Registry #11](https://github.com/OpenRGD/rgd-modules/blob/1cafe62fefb8d8b329479fee0cea5164caefd32c/docs/MOD-DIST-01.md) and [Core R04 #93](https://github.com/OpenRGD/openrgd/tree/32fd3c2ac5d7766c9871ba10ed938806a41717f1/contracts/source-projection/v0.3.0) | Reuse the producer comparison, exact lock syntax, static script classification and direct pins. This replay examines the missing dependency payloads. Service projection and publication remain independent candidates. |

## Results on Linux x86-64

The [replay](../tests/native_review/replay.py) compares wheel metadata with
an independent [offline pip dry run](https://pip.pypa.io/en/stable/cli/pip_install/#cmdoption-dry-run).
It requires the exact resolved set of local paths and hashes. The numbers below
exclude the root wheel. No project, dependency or extension was installed or run.

| Input | CPython 3.12.16 | CPython 3.10.22 |
| --- | --- | --- |
| [PERIPH main](https://github.com/OpenRGD/rgd-periph/tree/7741790b65da1ebbd3ee1127162ab98bc89e4300) | 8/8 owner-hashed wheels, including `rpds-py==2026.9.1` | 8/8 **lab** hashes match, including `0.30.0`. The root requires `>=3.12,<3.13` and is refused. No downgrade. |
| [Cognition #25](https://github.com/OpenRGD/rgd-cognition/tree/2ecefcfae8f4c0b9e477d602ae434e1a9a90e94e) and [#41](https://github.com/OpenRGD/rgd-cognition/tree/af6240d110650c55418c3b1c31d1574799397baa) separately | 6/6 dependencies for each build, including `rpds-py==2026.5.1` | 6/6 for each, including `0.27.1`. Its WHEEL uses one compound tag header. Keep this spelling under review. |
| Shared PERIPH and Cognition #25 environment | Refused by the resolver. Direct `jsonschema` pins are 4.23.0 and 4.26.0. | PERIPH fails its Python requirement before a joint decision. |

The PERIPH package inputs and both lock files also match [#18](https://github.com/OpenRGD/rgd-periph/tree/c204347ac318b4742ef3c116b6f0a2518eca86dd).
The selected transitive versions differ for `rpds-py` and `typing-extensions`
(4.16.0 versus 4.15.0). Do not harmonize producer choices implicitly.

**Same filename, different source.** Both Cognition branches declare
`rgd_cognition-0.1.0a1-py3-none-any.whl`. Six source paths differ. #25
produced 114,247 bytes and #41 produced 110,352. The [measured SHA-256
values](../tests/native_review/measurements.json) differ and reproduced on
both interpreters. Never key the cache by filename or distribution version.
[C.1](https://github.com/OpenRGD/rgd-cognition/issues/2#issuecomment-8235239576)
must select one converged source and wheel and own its exact per-target
runtime hashes. The current CI file supplies versions. The review hashes
are observations only. Exclude setuptools and wheel from this runtime set.
The [#42 lab](https://github.com/OpenRGD/rgd-cognition/tree/6474e97213ff26da7106b4c878ba8556d8eb3103)
and any future model, index, GPU or provider dependencies need separate
selection. These six dependencies describe the existing CLI packages only.

## Why the current readers correctly stop

The tests exercise the Manager's package checks directly on frozen inputs.
Neither root is presented as an admitted module. Earlier catalog and inventory
checks can refuse these inputs before package inspection.

1. **Metadata.** All three root wheels report only `Dynamic: license-file`.
   D.3 returns `PACKAGE_METADATA_UNSUPPORTED`. Each embedded license matches
   its selected Git input. PyPA describes [Dynamic](https://packaging.python.org/en/latest/specifications/core-metadata/#dynamic-multiple-use)
   in a wheel as informational. Review a narrow exception for this field
   only with an exact license path, bytes, source and recorded build evidence.
   Keep dynamic dependencies, unknown fields and external requirements closed.
2. **Pure dependencies.** `six==1.17.0` and `rfc3339-validator==0.1.4`
   use `py2.py3-none-any` with two expanded headers. D.3 constructs a
   `py3-none-any` basename and requires a single tag. Preserve the observed
   filename. Compare expanded [tag sets](https://packaging.python.org/en/latest/specifications/platform-compatibility-tags/#compressed-tag-sets)
   from filename and WHEEL and require a compatible interpreter tag. A
   pure root conveys no compatibility guarantee for its dependencies.
3. **Native dependencies.** All four `rpds-py` wheels have a CPython-specific
   ABI, a single x86-64 ELF extension and the manylinux 2.17 / 2014 tags.
   D.3 rejects their tags. Core's pure reader rejects the native member in
   three cases. The PERIPH lab member exceeds the 1 MiB entry limit by
   6,272 bytes. Preserve those limits and refusals on the existing path.

Static `readelf` inspection found no RPATH, RUNPATH or TEXTREL flags. The
observed direct dependencies were the Linux loader, libc, libpthread and
libgcc_s. Cognition's 3.10 sample also listed libdl and librt. The highest
observed GLIBC symbol version was 2.14. Keep the [declared manylinux
floor](https://peps.python.org/pep-0600/) of 2.17. The local host had
glibc 2.41. No dynamic loading, CPU feature qualification, transitive
system library proof or other architecture is covered.

## Admission decisions and ownership

| Owner | Before the next positive decision |
| --- | --- |
| Core and producers | Extend the existing distribution evidence with a separately versioned target selection. Bind each dependency's original filename, size, hash, interpreter, ABI and platform tags to its lock and root. Keep the module wheel slot and record the embedded native extension within its dependency. |
| Registry | Bind the selected dependency inventory and provenance to the exact reviewed release through existing publication and disposition checks. Preserve same-key conflict, withdrawal, revocation and rollback protections. A hash from a CI download is insufficient publisher evidence. |
| Manager | Reuse D.3 for closure and D.2 for current custody. Require an exact host interpreter and toolchain identity, SOABI, OS, machine, libc, compatible tags and explicit native policy. Reject unsupported files, undeclared system libraries, search paths, missing or surplus wheels and incompatible targets. No source build, online repair or fallback. |
| InstallationEngine and JobJournal | Bind the module key, release and dependency digests, host, policy, environment destination and script selection into one explicitly approved plan. Recheck before effects. Use a private, versioned final path and commit visibility atomically after inventory verification. Virtual environments can contain absolute paths. Never relocate a prepared environment blindly. Preserve receipts, idempotency, interruption recovery and separately authorized rollback. |
| Runtime owner | Control process credentials, file and network access, resource limits, explicit start, health, stop and cleanup. Keep software immutable and separate writable state and injected secrets. PERIPH owns the hardware lease. Cognition owns model and provider policy. Console presents evidence and requests authorized operations. |

The replay starts two empty, pip-free [virtual environments](https://docs.python.org/3.12/library/venv.html)
twice each per interpreter. The neighboring jsonschema wheel is readable as
metadata by explicit path and absent from ambient discovery despite a
deliberate `PYTHONPATH` override under [isolated mode](https://docs.python.org/3.12/using/cmdline.html#cmdoption-I).
This tests path separation only. Keep the system and user sites disabled,
exclude [startup hooks](https://docs.python.org/3.12/library/site.html),
and require an independent process boundary before executing native code.
Installed-environment recovery, service discovery and authorization remain open.

## Reproduce

Use the [workflow](../.github/workflows/ci.yml) test tools and exact source
checkouts. The [test driver](../tests/native_review/run.sh) checks revisions,
uses the producer build recipes and obtains hash-pinned binary test inputs.
For a completely local replay set `PIP_NO_INDEX=1` and point `PIP_FIND_LINKS`
at the prepared wheel directories. Only test preparation can fetch packages.
The 3.12 job rebuilds PERIPH. The additional 3.10 lab comparison takes the
original 3.12 wheel as a fifth argument to exercise the refusal.

```bash
bash tests/native_review/run.sh .upstream/core_published .upstream/periph_review \
  .upstream/cog25 .upstream/cog41
```

A passing replay confirms these observations and refusals. It grants no
installation, activation, merge, production publication or robot access.
