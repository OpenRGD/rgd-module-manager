#!/usr/bin/env bash
# The read profile has shut down. Only the two non-authorizing requests and
# the public catalog commitment cross into this fresh owner qualification.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
upstream="$(cd "$1" && pwd)"
current="$upstream/core_current"
test "$(git -C "$current" rev-parse HEAD)" = f658019b4c2a31b56303629ac1ae46762e68553c
git -C "$current" diff --exit-code HEAD -- contracts docs/history/extension-architecture/somatic-alignment-review/contracts
export PYTHONPATH="$root/src:$root/tests:$upstream/registry_legacy"
for component in module-publication module-vocabulary release-ledger release-admission module-planning manager-service; do
    diff -qr "$upstream/core/contracts/$component" "$current/contracts/$component"
    export PYTHONPATH="$PYTHONPATH:$current/contracts/$component/v0.1.0"
done
history=docs/history/extension-architecture/somatic-alignment-review/contracts
diff -qr "$upstream/core/$history" "$current/$history"
echo "CORE_74_OPERATION_INPUTS_PASS"
python "$root/tests/accept_install.py" "$2" source_only
python "$root/tests/accept_install.py" "$2" build
python "$root/tests/accept_install.py" "$2" source_only --crash
