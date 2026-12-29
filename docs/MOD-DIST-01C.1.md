# MOD-DIST-01C.1 · Authenticated catalog bootstrap, persistence and recovery

**Offline candidate for the local read-only service.** The service can now open
the [independent Registry preview](https://github.com/OpenRGD/rgd-modules/blob/bf649b1ef93639019f19882a556bcfb5c5031ca4/docs/MOD-DIST-01C.md)
without an embedding application. An operator selects one catalog per prefix.
The default command continues to expose only `LEGACY_LOCAL`.

## What the operator supplies

Use an unprivileged Linux account, stable local filesystem, private socket
directory and existing reviewed Manager prefix with an initialized JobJournal.
Keep the [service ABI](SERVICE.md), pinned Core paths, legacy backend and the
`preview` dependency versions from this repository. Provision the config
independently of the distribution bundle. Use absolute paths, owner-only
directories (0700) and regular single-link files (0600), without symlinks.
Each input is limited to 65,536 bytes.

The owner config is one closed JSON object. These are local settings. The
consumer ABI accepts none of them as overrides.

| Key | Required value |
| --- | --- |
| `schema_version` | `openrgd.manager-catalog-config.v0.1-candidate` |
| `root_sha256` | Independently trusted commitment to the exact original TUF root bytes |
| `timestamp_sha256`, `catalog_sha256` | Owner-selected commitments to this exact timestamp and catalog |
| `host`, `policy` | Core v0.1.0 HostContext and PlanningPolicy objects for the same host |
| `grants_authority` | `false` |

Digests are `sha256:` followed by 64 lower-case hexadecimal digits. A root
hash copied from untrusted input establishes no trust. During onboarding,
verify it through an independent channel. The policy supplies the catalog
and ledger IDs. The two embedded objects use Core's deterministic
`encode_proposal` bytes for lock computation. Owners can revise their local
allowlist, but the prefix, root digest, host ID, catalog ID and ledger ID
remain bound. Changing planning inputs changes the lock.

For example, with independently provisioned pins in the environment and
reviewed Core inputs in a private owner directory, create a **new** file.

```bash
umask 077
python - <<'PY'
import os
from pathlib import Path
from proposal import encode_proposal, parse

config = dict(schema_version="openrgd.manager-catalog-config.v0.1-candidate",
              root_sha256=os.environ["ROOT_SHA256"],
              timestamp_sha256=os.environ["TIMESTAMP_SHA256"],
              catalog_sha256=os.environ["CATALOG_SHA256"],
              host=parse(Path("host.json").read_bytes()),
              policy=parse(Path("policy.json").read_bytes()),
              grants_authority=False)
with open("config.json", "xb") as f:
    f.write(encode_proposal(config))
PY
```

The separate offline bundle contains exactly `catalog.json` (the raw bytes of
`catalog/preview-v0.1.json`), `timestamp.json`, `snapshot.json` and `targets.json`.
Include `root.json` **only at first enrollment**. Keep signed bytes intact,
including whitespace. The local fetcher maps versioned TUF requests to these
in-memory bytes. There is no network transport, publisher delegation,
key rotation or trust-on-first-use in this profile.

## Start and restart

Use one command at a time. Stop the previous reader before switching inputs.
The following examples use shell variables for reviewed absolute paths.

```bash
manager=(python -m rgd_module_manager.service --prefix "$PREFIX" --socket "$SOCKET")
"${manager[@]}" --catalog-config "$CONFIG" --catalog-bundle "$INITIAL" --catalog-bootstrap
# After stopping the service, reverify the committed bytes without the original bundle.
"${manager[@]}" --catalog-config "$CONFIG"
# After stopping again, present the next config and complete four-file bundle.
"${manager[@]}" --catalog-config "$NEXT_CONFIG" --catalog-bundle "$NEXT"
```

Check `manager.describe` for the expected snapshot. With the service running,
use the existing CLI from a second shell.

```bash
client=(python -m rgd_module_manager.consumer_cli --socket "$SOCKET")
"${client[@]}" describe
"${client[@]}" discover CATALOG_PREVIEW
"${client[@]}" plan-preview "$CATALOG_SHA256" "$REQUEST"
"${client[@]}" discover LEGACY_LOCAL
```

A stale digest yields `CATALOG_CHANGED`. Withdrawn and revoked releases remain
visible and yield `PLAN_REJECTED` for a current request. The lock is advisory.
The service opens the existing job journal read-only. No install, execution,
lifecycle change, publication, operator authority or activation follows.

## Recovery

One cooperative prefix lock covers verification and serving. The Manager
stages TUF work privately and publishes one bounded, checksummed snapshot at
`$PREFIX/.rgd-manager-catalog/state.json` using file sync, atomic replacement
and directory sync. It stores exact role and catalog bytes. Initial enrollment
publishes the whole directory only after verification. A service start may
fail to bind its socket **after** committing a new view. Inspect the local
`data.phase` for diagnosis. Never edit it, delete state or restore an older copy.

| Observed state | Permitted action |
| --- | --- |
| No directory after a failed first verification | Correct the independent inputs and explicitly enroll. Missing previously enrolled data requires owner investigation. |
| `ready` | Reopen with matching pins or request a new explicit refresh. Reopening runs TUF again. |
| `pending` | An update began. Supply the same config values and byte-identical update bundle with the recovery command below. Ordinary start and a different update are refused. |
| `blocked` | Verification failed. Correct the bundle and pins, then explicitly recover against the retained TUF versions and the last accepted catalog. A newer signed snapshot may be required. |
| Missing file in an existing directory, invalid state, missing pending inputs, changed scope or lost storage | Stop for owner review. No automatic rebootstrap, stale fallback or bypass. |

```bash
"${manager[@]}" --catalog-config "$NEXT_CONFIG" --catalog-bundle "$NEXT" --catalog-recover
```

The recovery flag applies only to catalog refresh. If replay of a pending
update ends in a verified rejection, inspect the new phase before supplying
a corrected update. A successful recovery returns the store to `ready`.
Input and pin checks run before TUF updates. Verification errors stop startup
before opening the socket. Interrupted staging directories are never read as
state. Inspect leftover files and stale sockets separately with the service
stopped.

The existing extracted TUF client authenticates the direct target. Core's
`check_successor` compares the last accepted catalog and retains withdrawal
and revocation history even after a newer signature. A failed refresh can
advance the trusted timestamp or snapshot. Those bytes stay in the blocked
store with the previous catalog. A successful refresh must match every
offered role, including equal-version cache hits and metadata commitments.

## Limits and evidence

This is an as-of review. Refresh through explicit restart. No live revocation
feed runs in the daemon. The earliest role expiry or an observed backward
clock step during service checks disables preview and description with
`SOURCE_UNAVAILABLE` until restart. Explicit legacy and job reads remain
available. Assume trusted system time, stable parents and trusted same-UID
custody. The checksum detects local damage. Protection against a malicious
owner, whole-prefix deletion or disk rollback requires independent custody.
Root rotation, online updates, production enrollment and Python service
installation remain open.

Run `bash scripts/check_catalog.sh .upstream` with the CI checkouts. The
independent capture is pinned to Registry #12 and signed with fresh test keys.
The tests compare its exact advisory lock, exercise rejection and recovery,
terminate separate interpreters on either side of publication, and use stock
service and consumer processes on AF_UNIX. They do not reproduce the external
build, attest to production key custody or access hardware.
