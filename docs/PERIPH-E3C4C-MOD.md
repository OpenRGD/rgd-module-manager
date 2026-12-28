# PERIPH-E.3C.4C-MOD · Manager transport and package review

28 December 2026 · Source candidate only. [PERIPH #17](https://github.com/OpenRGD/rgd-periph/blob/0cc9163d7db2eef34a7ba4604122490d2b6f987a/docs/SUCCESSOR-SECURITY-RECONCILIATION.md) · [Tracker](https://github.com/OpenRGD/rgd-periph/issues/2) · [Manager identity review](https://github.com/OpenRGD/rgd-module-manager/pull/9#issuecomment-8027612097).

## Manager disposition

| Scope | Decision | Evidence and limits |
|---|---|---|
| SC-03 | ACCEPT finding, CHANGE implementation | Validate positive exact integer lengths through 65,536, strict bytes and progress, finite nonnegative clock and absolute deadline. Check both sides of each receive, including the final fragment. |
| SC-04 | ACCEPT finding, CHANGE Manager send | Send the existing frame once. Refuse success at or beyond expiry, on observed regression or invalid return. No automatic replay. The legacy PERIPH host sender remains a separate owner decision. |
| SC-05 | ACCEPT local tests | Keep AF_UNIX peer credentials, private path, single request and write half-close. Require timely EOF with no trailing byte. UID is only OS peer evidence. |
| SC-08 | CHANGE both TLS paths, HOLD operational qualification | Bound connect, handshake, peer checks, instance prefix where applicable, frame I/O, validation and clean shutdown through the return from unwrap and close. A late server observation cannot retract an already delivered response. |
| SC-09 | CHANGE / HOLD as in EXT-01C.7A.1 | No changes to session, appointment, holder, denial persistence, scope or human approval. A timely connection supplies none of these. |
| E.3D | ACCEPT NO-EXTRACTION for Manager | Keep the local primitives private to Manager. No shared library, wire profile, provider, authorization or persistence service. The cross-owner decision remains with PERIPH. |

### Timing and uncertainty

Each side of each connection starts one monotonic budget. A listener starts on acceptance. The Unix server no longer grants a fresh timeout for the response. The Console relay has a separate authenticated connection, while its Unix caller retains its own budget. Keep the existing TLS durations of three seconds for reads and twelve seconds for operations. Both protocols retain their own ALPN, exact peer enrollment, framing, role rules and closed schemas. The two listeners must remain separate on a given prefix.

The budget checks samples that the process can observe. It cannot preempt OS or TLS calls, bound synchronous owner work or attest continuity between samples. A response timeout does not cancel a queued or running job. Only the owner commits job transitions. After attempted transmission a local operation-channel error is unconfirmed (`TransportError` with `OUTCOME_UNKNOWN`, existing CLI exit 3). A verified typed owner rejection still requires a valid correlated response and timely clean shutdown. No synthetic wire error is created. Observe the original job or review with separately authorized access. Never replay a write, issue a replacement job, infer rollback or attribute an approval from a missing ACK.

## Reproduction and classification

Manager main `81839a48a9943288db1c515ff9301867b09fda79` and draft #9 `a9e43260151330b3ca5e742a18aef67e8f91ce30` shared transport blob `015627147568d5be4283cb70302366c8971cade6`. The latter adds an optional lab admission parameter to the operation listener. The original Core service input remains `b06d556291883006d530590a12663059c510184e`. The [install ABI](EXT-01C6.md) remains 0.1.0, schema SHA-256 `fd0529859aee9ec32fcc94b68db5398d3ab48d9c3eb1846df61aa33980cb17de`.

The unmodified #17 comparison on the original Manager sources reproduced IO-04/06 (size), IO-14 (late final bytes), IO-15/16 (regressions), IO-18/19 (invalid progress) and SEND-03/04 (late send). The two other send differences in #17 belong to PERIPH host. A leaf observation alone does not establish an externally visible operation outcome.

- Run [the Manager suite](../scripts/conformance.sh) with its pinned inputs. [The additional tests](../tests/test_transport_budget.py) use disposable socket pairs, loopback mTLS, isolated SQLite and injected transport clocks in both interpreter modes. These include server and client shutdown, missing close notification, partial write, late final reads, half-close, and an unconfirmed submission followed only by a read of the original queued job.
- The frozen [observer](https://github.com/OpenRGD/rgd-periph/blob/0cc9163d7db2eef34a7ba4604122490d2b6f987a/labs/independent_io/parity.py) on this successor reports **12 PASS, 6 FAIL, 16 UNSUPPORTED** for Manager reads and **7 PASS, 1 UNOBSERVABLE** for Manager sends. Keep those classifications. Its status mapper does not recognize five explicit input, clock or progress rejections. IO-15 exposes 100 then 109, skipping the first read's post-call 110. This observer cannot exercise that transition. SEND-08 cannot report byte progress after an opaque sendall error.
- The separate [offline check](../tests/observe_transport_reads.py) consumes the original hash-pinned [vectors](https://github.com/OpenRGD/rgd-periph/blob/0cc9163d7db2eef34a7ba4604122490d2b6f987a/docs/portable-leaf-vectors-2026-12-01.json) as data only. With the same test PYTHONPATH run `python -B tests/observe_transport_reads.py /path/to/portable-leaf-vectors-2026-12-01.json` and repeat with `-BO`. It exposes both post-call and next pre-call samples and compares typed status, confirmed bytes, attempts and released bytes. **18 supported matches, 16 unsupported**. No independent limit parameter, raw write API or decimal signed-tick interface is introduced. This is supplementary evidence outside CI. PERIPH owns any successor observer and independent acceptance.

## HW-01A · HW-R08

**ACCEPT the ownership boundary. CHANGE the future distribution contract. HOLD package admission and activation.** The [manifest on #16](https://github.com/OpenRGD/rgd-periph/blob/9fe777ca3f9988c6dfad0cbe51088e2b8da3170e/packaging/module-manifest.candidate.json) declares `org.openrgd.periph@0.1.0-alpha.1`, Python `rgd-periph-host==0.1.0a1`, source archive and wheel, and `not_registered`. The [Registry legacy installer](https://github.com/OpenRGD/rgd-modules/blob/ceea2c90ab5d8511e1d54724f7056b7c84a5a52f/rgd_registry/core.py) requires `pinned_git_cargo`. The current authenticated profile admits only the pinned Calibration qualification. No relabelling or fallback.

1. Registry and Core must review a versioned Python/service distribution profile. Bind publisher, accepted release, platform and Python tags, exact source and wheel hashes, dependency wheels and lock, separate Rust inputs where applicable, and allowed broker/control entry points. Require a separate build decision for executable build steps.
2. Manager would plan, stage and verify installed files, dependencies and entry points in an isolated prefix through its existing InstallationEngine and JobJournal. Record exact plan, artifact and verification evidence in the installation receipt. Reject substitutions, unpinned resolution, incompatible hosts, unexpected entry points and implicit startup. No second installer, supervisor or journal.
3. PERIPH separately owns resource binding, re-admission, exclusive acquisition, leases, revocation and lifecycle. Specialist owners retain their effects. Rebinding, conflicting units, missing current authority or unverified recovery must not trigger fallback, launch or device access. Console can present scoped evidence. Neither catalog visibility nor installation constitutes activation or hardware permission.

No release, production login, service registration, physical test, downstream repin or cross-owner gate closure follows from this review.
