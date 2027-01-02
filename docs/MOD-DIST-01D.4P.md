# MOD-DIST-01D.4P · Authorized application installation and companion handoff

Stacked on [Manager #27](https://github.com/OpenRGD/rgd-module-manager/pull/27). Use [Core #111](https://github.com/OpenRGD/openrgd/pull/111) at `2bf42205003b4049a46b002fd0f6fa482f098215`, [Registry #25](https://github.com/OpenRGD/rgd-modules/pull/25) at `bc377df9cc9a17f7e097db744c29d938296b7dcb` and the [4O inputs](MOD-DIST-01D.4O.md). Include Core's `contracts/application-session/v0.1.0` on the reviewer path as in [CI](../.github/workflows/application-admission.yml). The verifier requires no Registry, producer checkout or signing keys.

## Owner procedure

1. Use the existing [4N acquisition](MOD-DIST-01D.4N.md) with an independently provisioned [4O release selection](MOD-DIST-01D.4O.md). Keep the 23 files in Manager custody, the original private request and deployment lock, and the protected owner inputs. A candidate assessment, offline v0.1 publication or source comparison is insufficient.
2. Provision a separate private, regular, single-link 0600 policy. Its schema is `openrgd.application-installation-policy.v0.1-candidate`. Use the same fields as [4G](MOD-DIST-01D.4G.md) with `extension_sha256=[]`. Set `owner_policy_sha256` to the independently selected digest of the complete v0.2 owner selection file. Verify module, version, host, non-root Linux owner, prefix, physical base interpreter, root artifact, deployment lock, validity window and revocation. Keep the owner files outside both inbox and prefix. Require stable private parents and one cooperative local writer.
3. Construct `WheelSource(config, request, lock, policy, interpreter, application_selection=owner_file)`. Pass it to `InstallationEngine.for_wheels(prefix, source)` with the prefix's existing JobJournal. Initialize the journal once on a new prefix only. Use `source.inputs()` and `engine.prepare` to review the exact plan. Require the existing terminal `LocalApproval` bound to this plan and job. Do not pipe consent, accept an approval from the producer or infer consent from acquisition.
4. Call `JobJournal.submit` and `JobJournal.run` explicitly using the existing 4G procedure. A queued job may be cancelled. Review must be renewed after owner restart. Only the authenticated application release and a separate valid installation decision permit staging. Legacy wheel and deterministic CLI admission rules remain unchanged.
5. Verify the journal result and current files. Only the local trusted owner can call `journal.companion_receipt(job_id)` after success. Transfer its canonical bytes privately to the selected application verifier, never to a user document, browser, catalog or log. Discard transient copies after use. This method provides no session, process or activation authority.

## Layout and evidence

The existing wheel writer uses Core's application replay to verify all archive members, exceptional wheel bounds and the single inert Typer document. It shares the environment, aggregate limits, staging, empty interpreter check and atomic no-replace commit with the CLI profile. There is no pip invocation, resolution, script generation, bytecode, VCS metadata or application launch during installation. The existing journal remains the only installation history.

| Record | Purpose |
| --- | --- |
| `openrgd.application-wheel-plan.v0.1-candidate` | Explicit job approval over release and decision pins, both builder commitments, requirement, environment and complete file inventory |
| `openrgd.application-installation-receipt.v0.1-candidate` | Installed inactive, checked against the exact approved plan and final bytes |
| `openrgd.manager-installed-companion.v0.1-candidate` | Private derived projection of both approval proofs and the successful job, current publication and installed Core sources |

This first approved layout is restricted to the pinned pure application graph and target. The test site contains 733 original wheel members plus a separate pyvenv.cfg. The earlier pip test site has 753 members including rewritten RECORDs and installer metadata. It cannot satisfy this job. The 104 measured Core sources must exactly match `sha256:1ff98219182399bf23931965c19cb698ec3a79b0680e2481e109bf1a162d9fab`. The unmodified Profile #9 CoreAdapter consumes the commit, version, URL and file inventory on the trusted build_receipt path. It checks bytes. The Manager is responsible for authenticating the handoff and retaining custody. Never infer trust from arbitrary matching JSON.

## Recovery and interactive boundary

After interruption call `reconcile` explicitly. A remaining stage or an unverifiable final tree stays in recovery. A renamed tree can be recognized only from journal approvals, current release evidence and identical bytes. Recovery never retries the install. Existing terminal history and file verification remain available without live credentials. Reissue requires the original owner, selection, unchanged policy, retained inputs and currently selectable release. A timestamp-only refresh may advance without changing the catalog pair or host inputs. A changed deployment, blocked refresh, withdrawal, revocation or altered site blocks live handoff. Expiration of installation consent blocks new effects. Reading evidence cannot extend that consent.

[Core's session contract](https://github.com/OpenRGD/openrgd/blob/2bf42205003b4049a46b002fd0f6fa482f098215/contracts/application-session/v0.1.0/README.md) defines a separate, time-limited, foreground operation. Only a trusted supervisor can supply origin, containment and termination evidence. Durable session transitions, independent runtime approval, enforcement, private file exchange and end-to-end close, revoke and restart acceptance remain outstanding. No application may enter the deterministic CLI execution path.

## Profile acceptance scope

Conformance uses actual [Profile #9](https://github.com/OpenRGD/rgd-profile/pull/9) at `d5c8221b7222addd93be079be121b009360df3bf` with org.example.profile, disposable role keys and a test pseudo-terminal. The test invokes the installed verifier in an isolated child after installation. No interactive service is started. Actual org.openrgd.profile delegation, both operational builder statements, alternative trust decisions, opaque document approval and publication remain with their independent owners. No production authorization is asserted.
