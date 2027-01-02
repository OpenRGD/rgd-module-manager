# MOD-DIST-01D.4K — Application resource and dependency admission

Draft on Manager #22. This is a technical comparison of a disposable
site-packages tree against independently selected wheel bytes. It is
deliberately outside the CLI release, installation and execution protocols.

| Owner | Input |
| --- | --- |
| [Core #105](https://github.com/OpenRGD/openrgd/pull/105) | `eb1a7437914a35112aa2241717e23f497c01bf52` |
| [Registry #20](https://github.com/OpenRGD/rgd-modules/pull/20) | `250b7a148d3a08f8c575966d40c83c645d887d10` |
| [Profile #7](https://github.com/OpenRGD/rgd-profile/pull/7) | `a0d7e16ef6dacde783cbe9d0f749f7b8d15c66a6` |
| [Profile #8 evidence](https://github.com/OpenRGD/rgd-profile/actions/runs/53272098010/artifacts/18455491935) | `9083d810d39b1e636cd49f9fdbf434e49a1d7f34` |
| Core as application dependency | `2647c38320b3085a932a0c1eab3d9b1b3aa46e24` |
| Core materials | `sha256:88deadd17d1d6ccdc317f9187773d321f0faf8c66e4bf2db48433978112918b1` |
| Registry review | `sha256:d7153552fbbd9f95287ac088222924d5ac8306aa63af2a542384b69058b7e28f` |
| Manager observation | `sha256:cde7218eb22efce4c1e0453db5fd88f8643584053258c8e13536d21ef32f6b20` |

## How to reproduce

The [read-only workflow](../.github/workflows/application-admission.yml)
uses Core's test action to reconstruct the two roots and the eight third-party
wheels for CPython 3.10.22 Linux x86_64. Profile has no dependency metadata
edge to Core. Both are selected explicitly. Registry intake runs in a separate
process and emits a pinned HOLD review. Only the test harness uses pip against
the closed local lock in an empty temporary environment.

`rgd_module_manager.application_review.observe` takes the owner-controlled,
absolute path of a quiescent test site, the Registry review bytes, Core
materials, selection, lock and wheel map. It replays Core offline and compares
the exact payload and directory inventory. It refuses missing or extra entries,
file or directory substitution, hard links, changed resources, modified Core
sources, unsolicited VCS metadata, unexpected hooks and altered RECORD rows.
The RECORD entries that point outside site-packages are restricted to the five
declared script names. Only their row shape is checked. No such path is opened.

The accepted test tree has 732 wheel members plus INSTALLER and REQUESTED for
each distribution. Ten RECORD files have been rewritten by pip. The comparison
covers the original rows and expected generated metadata. The 104 Core source
files and the three static resources match the exact sources. The held Typer
Markdown file is treated as opaque bytes. Pygments uses the new bounded pure
review limits. The output is a deterministic observation and grants no rights.
It does not cover the interpreter, wrapper bytes, running processes, live
prefixes or recovery. It cannot satisfy CoreAdapter's build receipt check.

## Disposition

**Technical review PASS. Release, Manager installation and interactive launch
HOLD.** The producer must settle the license, namespace and held dependency,
then supply authenticated provenance for the two roots and the eight remaining
wheels. Require an independently verifiable Core dependency receipt and
Registry approval before an application can enter the authenticated catalog.
Future Manager work must use InstallationEngine and JobJournal with an explicit
approval for the exact release and target. An interactive launch requires
separate consent, containment, stop, revocation and restart handling.
No new service endpoint, installer, launcher, journal or CLI fallback is added.
