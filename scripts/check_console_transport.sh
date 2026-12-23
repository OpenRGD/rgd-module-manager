#!/usr/bin/env bash
# Disposable CI only. No published ports, existing prefixes or shared secrets.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
upstream="$(cd "$1" && pwd)"
client="$upstream/console_client"
test "$(git -C "$client" rev-parse HEAD)" = 9a3563698ac37470ecd8d50ead7cf0c88857d528
git -C "$client" diff --exit-code HEAD -- apps/web/src/lib services/manager-client
# Official python:3.12-slim-trixie manifest, identical for both isolated processes.
image=python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
stage=$(mktemp -d)
manager=''
console=''
cleanup() {
    if [[ -n "$console" ]]; then docker rm -f "$console" >/dev/null || true; fi
    if [[ -n "$manager" ]]; then docker rm -f "$manager" >/dev/null || true; fi
    rm -rf -- "$stage"
}
trap cleanup EXIT
mkdir "$stage"/{common,manager-app,console-app}
cp -R "$root/src/rgd_module_manager" "$upstream/core/contracts" "$stage/common/"
# module-publication resolves three retained schemas relative to the Core checkout.
history=docs/history/extension-architecture/somatic-alignment-review
mkdir -p "$stage/common/$history"
cp -R "$upstream/core/$history/contracts" "$stage/common/$history/"
cp -R "$upstream/registry_legacy/"{registry,rgd_registry} "$stage/manager-app/"
cp "$root/tests/test_installation.py" "$upstream/registry_preview/tests/test_registry.py" "$stage/manager-app/"
cp "$client/apps/web/src/lib/"manager-bridge-{contract,server}.ts "$root/tests/console_bridge.mjs" "$stage/console-app/"
if [[ -n "${2:-}" ]]; then
    consumer="$upstream/console_request"
    test "$(git -C "$consumer" rev-parse HEAD)" = a545e61cefbc9763340ff4f19f7e0fc128aa0793
    git -C "$consumer" diff --exit-code HEAD -- apps/web/src/lib services/manager-client
    diff -qr "$client/services/manager-client/src" "$consumer/services/manager-client/src"
    for path in services/manager-client/{Cargo.lock,Cargo.toml} apps/web/src/lib/manager-bridge-{contract,server}.ts; do
        cmp "$client/$path" "$consumer/$path"
    done
    cp "$consumer/apps/web/src/lib/module-installation-draft.ts" "$stage/console-app/"
fi
cp "$client/services/manager-client/target/debug/openrgd-console-manager-client" "$stage/console-app/"
cp -L "$(command -v node)" "$stage/console-app/node"
python -m pip install --only-binary=:all: --target "$stage/common/deps" jsonschema==4.23.0
paths=/app:/common:/common/deps
host_paths="$root/src"
for package in module-publication release-ledger release-admission module-planning manager-service; do
    paths="$paths:/common/contracts/$package/v0.1.0"
    host_paths="$host_paths:$upstream/core/contracts/$package/v0.1.0"
done
PYTHONPATH="$host_paths" python "$root/tests/console_identities.py" "$stage"
# Only code and test inputs are mounted read-only. Secrets and state stay on per-container tmpfs.
chmod -R a+rX "$stage/common" "$stage/manager-app" "$stage/console-app"
launch() {
    local role="$1" uid="$2" network="$3"
    docker run -d --init --read-only --network "$network" --cap-drop ALL --security-opt no-new-privileges \
        --user "$uid:$uid" --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
        --mount "type=bind,src=$stage/common,dst=/common,readonly" \
        --mount "type=bind,src=$stage/$role-app,dst=/app,readonly" \
        -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH="$paths" "$image" sleep 300
}
provision() {
    local id="$1" role="$2"
    tar -C "$stage" -cf - "$role" | docker exec -i "$id" tar -C /tmp -xf -
}
manager=$(launch manager 24001 none)
console=$(launch console 24002 "container:$manager")
provision "$manager" manager
provision "$console" console
docker exec "$console" mkdir -m 700 /tmp/local
docker exec -i "$manager" python - <<'PY'
from pathlib import Path
import os
from uuid import uuid4
from rgd_module_manager.installation import InstallationEngine, approval_phrase
from rgd_module_manager.jobs import JobJournal
from rgd_registry import core
from test_installation import inputs
assert os.geteuid() == 24001 and not Path("/tmp/console").exists()
assert not Path("/var/run/docker.sock").exists()
root = Path("/tmp/state")
root.mkdir(mode=0o700)
engine = InstallationEngine(root)
journal = JobJournal.initialize(engine)
args = inputs(root, core.entry("org.openrgd.calibration", "0.2.0"))
plan = engine.prepare(**args)
journal.submit(job_id=uuid4().hex, plan_raw=plan, confirmation=approval_phrase(plan), **args)
Path("/tmp/before").write_bytes(journal.path.read_bytes())
PY

start_service() {
    local id="$1" role="$2"
    shift 2
    docker exec -d "$id" sh -ec '
        echo $$ > /tmp/service.pid
        role="$1"
        shift
        exec python -m rgd_module_manager.console_transport --identity "/tmp/$role" --port 24680 "$@" > /tmp/ready
    ' sh "$role" "$@"
    docker exec "$id" sh -ec '
        for n in $(seq 1 80); do
            if test -s /tmp/ready; then head -n1 /tmp/ready; exit 0; fi
            sleep 0.1
        done
        exit 1
    '
}
stop_service() {
    docker exec "$1" sh -ec '
        pid=$(cat /tmp/service.pid)
        kill -INT "$pid"
        for n in $(seq 1 80); do
            if ! kill -0 "$pid" 2>/dev/null; then rm -f /tmp/ready /tmp/service.pid; exit 0; fi
            sleep 0.1
        done
        exit 1
    '
}
check_handler() {
    docker exec "$console" /app/node --experimental-strip-types /app/console_bridge.mjs "$@"
}

first=$(start_service "$manager" manager serve --prefix /tmp/state)
[[ "$first" =~ ^[0-9a-f]{32}$ ]]
test "$(start_service "$console" console relay --instance "$first" --socket /tmp/local/relay.sock)" = READY
check_handler active "$first"
stop_service "$manager"
check_handler offline "$first"
second=$(start_service "$manager" manager serve --prefix /tmp/state)
[[ "$second" =~ ^[0-9a-f]{32}$ && "$first" != "$second" ]]
check_handler stale "$first"
stop_service "$console"
test "$(start_service "$console" console relay --instance "$second" --socket /tmp/local/relay.sock)" = READY
check_handler active "$second" "$first"
if [[ -n "${2:-}" ]]; then
    mkdir -m 700 "$2"
    for file in source_only.json build.json source.sha256; do
        docker exec "$console" cat "/tmp/local/$file" > "$2/$file"
    done
fi
stop_service "$console"
stop_service "$manager"
docker exec "$manager" python -c '
from pathlib import Path
from rgd_module_manager.installation import InstallationEngine, writer_lock
from rgd_module_manager.jobs import JobJournal
root = Path("/tmp/state")
journal = JobJournal(InstallationEngine(root))
with journal._coordinator(), writer_lock(root):
    assert not (root / "modules").exists()
    assert journal.path.read_bytes() == Path("/tmp/before").read_bytes()
    assert journal.list()[0]["state"] == "QUEUED"
'
echo 'CONSOLE_CROSS_UID_PASS 24002 -> 24001, restart, explicit rollback, unchanged journal'
