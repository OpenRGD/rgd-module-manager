# MOD-DIST-01D.4L · Installed dependency trust

## Selected inputs

Use the application workflow on this draft. It selects the original MIT Profile #9, Core #108 at `cb673d2136cdad761ca780c87b875c531ca93aa4` and Registry #23 at `9e0ecc711ea7f415961f4d5ea02e4fa9f363e1c1`. Registry replays #22 at `6c5d146d8c9fec9ba21e328b648233b27f05f4b9` in its test action. No Registry module is on the Manager import path. The ten-wheel lock and 4K review remain fixed.

| Input | SHA-256 |
| --- | --- |
| Pending Registry #21 decision | `7f9b7f6ddaaa7e12659a60d355bcdab52a40788c8d9a7471568a96fb40910e96` |
| Unsigned Registry #23 review | `1b133acf6a5041dd5e5af03c7f0ef77dcf265dcf8d1fc8841743ff09559d5aa0` |
| 4K observation | `2e27330b5a5140244880039c7f43c2b87c497a75aef4eb8d4aa290e3ece5fa84` |
| Installed Core inventory | `1ff98219182399bf23931965c19cb698ec3a79b0680e2481e109bf1a162d9fab` |

## Review and restart

The harness prepares the inputs, creates a disposable CPython 3.10.22 environment, installs with hashes and no index, then runs pip check. The read-only function `installed_dependency.review` receives the original 4K inputs, exact producer bytes, resolution, Registry provenance bytes and independently selected digest. Both proof arguments set to None select the fixed unsigned observation. The paired test uses reviewer-provisioned policy pins and the two policies and DSSE envelopes. Only the test harness reads the temporary pins. A submitted archive, site, report or session must never supply its own trust anchor.

1. Recompute the Core application and companion statements. Require the exact signed or unsigned Registry view. The authenticated owner evidence in this fixture is limited to org.example.profile. Registry verifies the TUF decisions. Manager checks the independently pinned result and verifies both DSSE envelopes again.
2. Walk a quiescent private site through the same bounded descriptors as 4K. Recompute the Core inventory directly from the 104 installed files. Bind the actual bytes of all 753 files, including rewritten RECORDs, and the path, owner, device and inode of the directory. No raw local path appears in the output.
3. For `verify_current` select the previous bytes and digest separately and replay everything. A new process must obtain identical evidence. Changed inputs, a relocated site, a replacement directory with another inode, signature downgrade and changed RECORD bytes require a fresh review. Site identifiers are local observations, with no defense against a hostile concurrent owner, inode reuse or rollback of the trusted inputs. Keep the tree and its ancestors protected and idle.

## Disposition

`openrgd.manager-installed-dependency-review.v0.1-candidate` always returns HOLD after successful comparison. No source map or launchable CoreAdapter receipt is exported. There is no write path or second installation engine or journal. Existing authenticated CLI behavior stays unchanged. Interpreter, wrappers, the running environment and browser sessions remain outside this check.

Before operational use, bind the companion proof to a shared application release decision with owner-approved policies, namespace and publisher delegation. Resolve the seven alternatives and the held Typer document explicitly. Admit the decision through the existing Registry writer and authenticated reader. Any durable trusted receipt then belongs to InstallationEngine and JobJournal under the approved plan, target and installation generation. A fresh runtime decision is separate.
