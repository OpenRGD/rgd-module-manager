#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
upstream="$(cd "$1" && pwd)"
extra="$(cd "${2:-$upstream/core_projected}" && pwd)"
core="$upstream/core/contracts"
registry="$upstream/registry_preview"
python "$root/scripts/verify_pins.py" "$upstream"
test "$(git -C "$extra" rev-parse HEAD)" = 1d1dd2f4a8a3e9f28ada90943232cae03de122db
git -C "$extra" diff --exit-code HEAD -- contracts
test -z "$(git -C "$extra" ls-files --others -- contracts)"
diff -qr "$core/build-provenance/v0.1.0" "$extra/contracts/build-provenance/v0.1.0"
shared="$core/module-publication/v0.1.0:$core/release-ledger/v0.1.0:$core/release-admission/v0.1.0:$core/module-planning/v0.1.0:$core/manager-service/v0.1.0"
export PYTHONDONTWRITEBYTECODE=1 PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1
export ACQUISITION_PATH="$root/src:$shared:$core/publication-trust/v0.1.0:$extra/contracts/build-provenance/v0.1.0"
export PYTHONPATH="$ACQUISITION_PATH:$upstream/registry_legacy:$registry:$registry/tests_trust:$registry/tests_ledger:$registry/tests_admission"
unset RGD_CAPTURE_EVIDENCE RGD_TOOL_WHEELS
if [[ "${3:-}" == "--evidence" ]]; then
    export RGD_CAPTURE_EVIDENCE="$(cd "$4" && pwd)"
else
    export RGD_TOOL_WHEELS="$(cd "$3" && pwd)"
    export PYTHONPATH="$PYTHONPATH:$extra/contracts/build-provenance/v0.2.0:$extra/contracts/source-projection/v0.1.0:$extra/contracts/source-projection/v0.2.0"
fi
for mode in -B -BO; do
    python "$mode" "$root/tests/test_acquisition.py" -v Acquisition
done
