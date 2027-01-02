# MOD-DIST-01D.4K — Application resource and dependency admission

Draft on Manager #22. This is a technical comparison of a disposable
site-packages tree against independently selected wheel bytes. It is
deliberately outside the CLI release, installation and execution protocols.

| Owner | Input |
| --- | --- |
| [Core #105](https://github.com/OpenRGD/openrgd/pull/105) | `6dc425fe9fb4e8400aca14569265a3ad1cd039e0` |
| [Registry #20](https://github.com/OpenRGD/rgd-modules/pull/20) | `338c88b5181d9027e38edf2eeb13ca79f965df2c` |
| [Core #106](https://github.com/OpenRGD/openrgd/pull/106) | `900a93cf75ae6c9564094a0c9973c09d5370370c` |
| [Profile #9](https://github.com/OpenRGD/rgd-profile/actions/runs/53277770256/artifacts/18457297183) | `d5c8221b7222addd93be079be121b009360df3bf` |
| Core as application dependency | `2647c38320b3085a932a0c1eab3d9b1b3aa46e24` |
| Core materials | `sha256:1a8c279230a09ae1bcddc038bc7adec41a17ee6ab3a4b3e2671cf6d5157be2e7` |
| Registry review | `sha256:c361ad754e8d71406612d13d34bd8f419aeef525119129d4e3e4006208730bcf` |
| Manager observation | `sha256:2e27330b5a5140244880039c7f43c2b87c497a75aef4eb8d4aa290e3ece5fa84` |

## How to reproduce

The [read-only workflow](../.github/workflows/application-admission.yml)
uses Core's test action to reconstruct the application, Core and the eight third-party
wheels for CPython 3.10.22 Linux x86_64. Profile #9 declares rgd==0.1.1. Its
Core wheel remains independently pinned. Registry intake runs in a separate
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

The accepted test tree has 733 wheel members plus INSTALLER and REQUESTED for
each distribution. Ten RECORD files have been rewritten by pip. The comparison
covers the original rows and expected generated metadata. The 104 Core source
files and the three static resources match the exact sources. The held Typer
Markdown file is treated as opaque bytes. Pygments uses the new bounded pure
review limits. The output is a deterministic observation and grants no rights.
It does not cover the interpreter, wrapper bytes, running processes, live
prefixes or recovery. It cannot satisfy CoreAdapter's build receipt check.

## Disposition

**Technical review PASS. Release, Manager installation and interactive launch
HOLD.** Profile #9 declares MIT. The #7/#8 lock is rejected even though the
package version is identical. Resolve the namespace, producer designation
and held dependency. Core #106 verified a historical publisher for annotated-doc
only. Seven more external publisher reviews and authenticated build evidence
for the application, Core and the dependencies remain outstanding. Require an independently verifiable Core dependency receipt and
Registry approval before an application can enter the authenticated catalog.
Future Manager work must use InstallationEngine and JobJournal with an explicit
approval for the exact release and target. An interactive launch requires
separate consent, containment, stop, revocation and restart handling.
No new service endpoint, installer, launcher, journal or CLI fallback is added.


## Handoff for a future interactive profile

Keep the deterministic CLI contract unchanged. An interactive application
must bind the verified entry point, interpreter, Core receipt and resource
inventory to an independently authorized, finite foreground session. Require
a protected local origin, private copies of input files, explicit export,
bounded resources, egress denied by default, no robot mounts or hardware
access, and explicit stop, revoke and restart semantics. This observation
neither implements nor approves that lifecycle or Console embedding.
