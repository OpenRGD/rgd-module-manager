# EXT-01C.5B.2B · Authenticated Console reads

**Candidate for joint review with Console 028A.2.** This lab qualifies a
single Linux host with two service UIDs. It leaves deployed backends,
Compose, Core schemas and Registry publishing unchanged. No production
credential, robot, provider or installed module is needed.

[Registry #10](https://github.com/OpenRGD/rgd-modules/pull/10) landed at
`ceea2c90ab5d8511e1d54724f7056b7c84a5a52f` before
[Manager #6](https://github.com/OpenRGD/rgd-module-manager/pull/6) at
`8c3aa1a8a7951fcb16b56af7c63df2d42c7982a5`. The
[paired source revisions](MOD-CONS-01.md) remain fixed, including Core
`b06d556291883006d530590a12663059c510184e` and the
[Console #24 handler and Rust client](https://github.com/OpenRGD/rgd-console/tree/9a3563698ac37470ecd8d50ead7cf0c88857d528).
The Registry preview pin is the reviewed tree of the Registry merge.
Core's publication validator also reads three schemas under its historical
extension contracts. Verify and stage them from that same checkout.

## Boundary and scope

The Console server and Rust client use their existing local private Unix
socket. A relay under their UID checks the local peer with the existing
[transport](../src/rgd_module_manager/transport.py). Only the relay and
the owner communicate over TLS. CI shares a loopback-only network
namespace between separate containers, with separate filesystems and
UIDs 24002 and 24001. No host networking, port publication, shared
writable volume, Docker socket or devices. Keeping that namespace private
is an operator responsibility. Do not start these processes on a public
gateway or proxy the Console route.

| Core request | Permitted read | Limit |
|---|---|---|
| `manager.describe` | Owner ABI and available sources | The complete Core method list describes the owner. It never expands the relay allowlist. |
| `discovery.list` | Explicit local catalog or authenticated preview | CLI provisions only the local source. Only an owner can supply an authenticated preview session through the Python API. No fallback or install eligibility. |
| `jobs.list` | Cursor page of up to 32 typed summaries | Core includes plan digests for the service. Console omits them and exposes only the eight projected job fields. No raw inputs, credentials, command or path. |
| `lifecycle.status` | Exact local release key | Passive read, no probe, process launch, physical status claim or actuation. |

Both ends enforce this list. Even valid Core `jobs.get`, `discovery.status`
and `planning.preview` calls are outside the profile. Invalid connections
receive no backend data. Typed owner errors keep their Core request binding.
The Console principal covers one trusted service UID. A process with that
UID belongs to the same trust boundary. Human identity and operator
approval are separate work for 028A.3.

## Identity and protocol

- Provision independent non-root roles out of band. Each uses a stable,
  absolute 0700 directory with single-link files owned by that UID, 0400
  or 0600. Provide `ca.pem` (private trust root), `cert.pem` (own leaf),
  `key.pem` (own key), `peer.pem` (exact opposite public leaf). Keep the
  issuer key offline. Use separate keys for every role and environment.
  Never put credentials under the prefix, in a browser or in Git.
- TLS 1.3 minimum with mutual certificate validation, exact peer DER pin,
  one role-specific DNS SAN, ALPN `openrgd-console-read/1` and no server
  tickets. The SANs are `manager.openrgd.invalid` for the server and
  `console.openrgd.invalid` for the client. They identify services.
  The only network address is numeric `127.0.0.1`. No DNS or redirects.
- One connection carries one read. Inside TLS the request starts with
  32 lowercase ASCII hex bytes naming the approved Manager instance.
  The owner rejects a mismatch before dispatch. Request and response each
  use a four-byte network-order length and 1–65536 unchanged Core bytes.
  Both sides validate correlation and instance. The relay requires a
  clean TLS shutdown before releasing a reply. The Unix leg keeps its
  original half-close protocol. No pipelining, retry or fallback.
- The TLS I/O deadline is three seconds per side. The synchronous owner
  serves one connection at a time. This test assumes bounded local reads
  and trusted, stable storage. It provides no process-wide resource limit,
  online certificate revocation or protection from a compromised owner.

## Qualification, explicit cutover and rollback

1. Keep the existing backend and its state separate. Use a fresh,
   disposable 0700 prefix with an existing audited journal for this test.
   Only Manager sees it. The legacy installer ignores Manager locks and
   must have no access. Never share a writable prefix across installers.
2. Run `python -m rgd_module_manager.console_transport --identity DIR --port PORT serve --prefix PREFIX`
   in the owner container. It opens SQLite read-only and refuses pending
   sidecars. It holds the job and install locks in writer order, creating
   private lock files as needed. It checks prefix, journal and lock file
   identity around reads. It never initializes the journal or recovers jobs.
   Other cooperative writers remain blocked for this qualification.
3. Read the instance ID from the trusted owner launch output, verify the
   intended prefix and source, then provision it to the relay explicitly.
   Run `python -m rgd_module_manager.console_transport --identity DIR --port PORT relay --instance ID --socket PATH`
   in the Console container. The private socket is created only after a
   successful authenticated description. Give the Console process its
   existing server-only [local bridge settings](https://github.com/OpenRGD/rgd-console/blob/9a3563698ac37470ecd8d50ead7cf0c88857d528/docs/CONSOLE-028A1-AUTONOMOUS-MANAGER.md)
   with this socket and its locked Rust executable.
4. Verify the source, exact Calibration 0.2.0 release, job page and passive
   lifecycle. A disconnect or restart leaves the autonomous route
   unavailable. Stop the old relay, verify the replacement instance out of
   band, start a fresh relay and reload inventory. Old cursors and instance
   references must be discarded. Rotate both pins by stopping and
   reprovisioning the pair, with new owner approval.
5. For rollback, stop new Console reads, stop both test processes, check
   journal bytes and released locks, remove the opt-in settings, then
   restart the Console with its original backend and separate prefix.
   Discard the lab credentials. Leave ambiguous state for owner review.
   Do not copy journals, run jobs or install software during rollback.

## Evidence and remaining decisions

Run `bash scripts/conformance.sh .upstream` with the dependencies in the
[workflow](../.github/workflows/ci.yml). Tests use ephemeral credentials,
a real TLS connection, a signed preview fixture and an isolated SQLite
journal. For the container check, build the locked Rust binary as in CI,
use Node 22 and Python 3.12, then run
`bash scripts/check_console_transport.sh .upstream` on a disposable
Linux Docker runner. It exercises the pinned TypeScript request handler
and Rust executable, including the default legacy choice, offline owner,
restart, explicit rebind, job redaction and selection of the legacy route
after opt-out. It checks that a submitted fixture stays queued and that
the journal bytes match after shutdown.

Console 028A.2 still owns full Next.js/browser validation of this topology,
host isolation, real service credentials, prefix inventory and operator
cutover approval. The test only switches the handler's backend selection.
It does not migrate a live prefix or test a production rollback. Keep the
existing deployment unchanged pending that review.
