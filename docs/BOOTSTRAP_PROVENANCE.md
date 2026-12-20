# EXT-01C.1 — bootstrap provenance

**2026-11-29 · candidate · independent repository bootstrap.**

- Source: [Registry staging PR #9](https://github.com/OpenRGD/rgd-modules/pull/9), exact commit `373356271d25cb96bf9c75dc2877a2124a879c6c`, subtree `migration/rgd-module-manager/`.
- Destination: OpenRGD/rgd-module-manager, public, MIT; initial README-only main `6e03972a9e027b68a6d1a745e93cbf7332fbea98`.
- Byte-exact import commit: `4e26d464ff26f7bbce8da10c6c14c93e6ed51bfd`. All 18 files were copied as exact Git blob contents, and the destination tree was compared to the source subtree by path, mode and Git blob SHA-1. No symlinks or executable-mode changes.
- [Staging CI](https://github.com/OpenRGD/rgd-modules/actions/runs/46202063890) verified the pinned Core/Registry/Console source interfaces, 12 new tests plus 12 retained preview regressions. Independent destination CI is a separate gate.
- The following documentation commit updates only the README and extraction map and adds this transfer record. Implementation, tests, workflow, license and upstream pins remain byte-identical.
- Exact equality is transfer integrity evidence, not an attestation of secure build provenance or production publication. The prior candidate scope, local trusted inputs, TUF cache assumptions and lack of installation/lifecycle authority are unchanged.

| Relative path | Mode | Original Git blob |
|---|---|---|
| `.github/workflows/ci.yml` | `100644` | `616450537540b61288d3668d60d86eeda5f6db3a` |
| `.gitignore` | `100644` | `f79f5452a2192bcbdff89e4db5cb5617a2365a4d` |
| `LICENSE` | `100644` | `ec2d73b95bc762f1dc84af7bf0548d9eaea756e0` |
| `README.md` | `100644` | `39a0b0268f24d4d5df1401f263bcfaf33706583e` |
| `UPSTREAM_PINS.json` | `100644` | `1dd29a5e5a5a111637b90bbb2b6a57900c35d361` |
| `docs/ARCHITECTURE.md` | `100644` | `fd58e6742d37cfcdcbf1b80c31bb5724ec5e54bd` |
| `docs/EXTRACTION_MAP.md` | `100644` | `5af1110e72eff493f3c52f83041b93ebe57189c2` |
| `pyproject.toml` | `100644` | `4fc3ac0d6cb71d22f90d8e073c7c44704aed8f88` |
| `scripts/conformance.sh` | `100644` | `27f5b82c23b1623c500a368c19926169abfd782b` |
| `scripts/verify_pins.py` | `100644` | `e37202b7ff93fc12624eee9deff860e37b39994a` |
| `src/rgd_module_manager/__init__.py` | `100644` | `5ce4b97a32aff88e5747a266045040fc5e7117d5` |
| `src/rgd_module_manager/cli.py` | `100644` | `078b06be46f644d0b24f8bb91255cfa60191b330` |
| `src/rgd_module_manager/legacy.py` | `100644` | `e3aa2dd15462c505be6f83e9baec35c17d966b58` |
| `src/rgd_module_manager/preview.py` | `100644` | `b0f6570fd0a44da96635f65783a45f6e9b4e6141` |
| `src/rgd_module_manager/preview_client.py` | `100644` | `c9907ab2dbd670cb212f57f9a4951d5fb6aa05b9` |
| `tests/run_preview_conformance.py` | `100644` | `f8b73646ac5def64d94499b824a7821a4cbdab70` |
| `tests/test_legacy.py` | `100644` | `cc787f87a6a6f4591b8645ba6297ad50406c6808` |
| `tests/test_preview_isolation.py` | `100644` | `f3c97cbc28967be5f14ef085da6df0d32f259346` |

No new package publication, catalog registration, device access, manager installation or cutover. The historical staging PR is not intended to merge.
