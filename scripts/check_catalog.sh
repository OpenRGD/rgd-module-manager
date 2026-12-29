#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
upstream="$(cd "$1" && pwd)"
capture="$(cd "${2:-$upstream/registry_capture}" && pwd)"
core="$upstream/core/contracts"
registry="$upstream/registry_preview"
python "$root/scripts/verify_pins.py" "$upstream"
test "$(git -C "$capture" rev-parse HEAD)" = bf649b1ef93639019f19882a556bcfb5c5031ca4
export RGD_CAPTURE="$capture/tests_projected/independent-preview.json"
echo "dfc2f753f5a6da4d76be292391fd4724a0a500432956a107f490d6810a063ab3  $RGD_CAPTURE" | sha256sum --check
shared="$core/module-publication/v0.1.0:$core/release-ledger/v0.1.0:$core/release-admission/v0.1.0:$core/module-planning/v0.1.0:$core/manager-service/v0.1.0"
export PYTHONDONTWRITEBYTECODE=1
# Test signers come from the historical pin. Only data comes from Registry #12.
export PYTHONPATH="$root/src:$shared:$upstream/registry_legacy:$core/publication-trust/v0.1.0:$core/build-provenance/v0.1.0:$registry:$registry/tests_trust:$registry/tests_ledger:$registry/tests_admission"
for mode in -B -BO; do
    python "$mode" "$root/tests/test_catalog.py" -v "${@:3}"
done
