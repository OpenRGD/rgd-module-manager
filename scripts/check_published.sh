#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
upstream="$(cd "$1" && pwd)"
core="$(cd "$2" && pwd)"
registry="$(cd "$3" && pwd)"
export RGD_TOOL_WHEELS="$(cd "$4" && pwd)"
python "$root/scripts/verify_pins.py" "$upstream"
test "$(git -C "$core" rev-parse HEAD)" = a6829a7341213568519210a4ebfd3ae0a0f14f02
test "$(git -C "$registry" rev-parse HEAD)" = ece616352209ee1f9f64f92ffa098260dbf3803c
for input in "$core" "$registry"; do
    git -C "$input" diff --exit-code HEAD --
    test -z "$(git -C "$input" ls-files --others)"
done

# One relocation, with the existing byte-exact preview client. No producer modules at runtime.
cmp "$registry/tools/catalog_preview_client.py" "$root/src/rgd_module_manager/preview_client.py"
sed 's/^from tools\.catalog_preview_client import /from .preview_client import /' \
    "$registry/tools/published_reader.py" | cmp - "$root/src/rgd_module_manager/published_reader.py"
c="$core/contracts"
old="$upstream/core/contracts"
for name in module-publication release-ledger module-planning manager-service publication-trust build-provenance; do
    diff -qr "$old/$name/v0.1.0" "$c/$name/v0.1.0"
done
# admission.py is Registry writer code. Compare the consumer and schema only.
for path in catalog_contract.py schemas; do
    diff -qr "$old/release-admission/v0.1.0/$path" "$c/release-admission/v0.1.0/$path"
done
export PYTHONDONTWRITEBYTECODE=1 PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1
export RGD_CAPTURE="$registry/tests_projected/independent-preview.json"
consumer="$root/src:$c/release-admission/v0.2.0"
for name in module-publication release-ledger release-admission module-planning manager-service publication-trust build-provenance; do
    consumer="$consumer:$c/$name/v0.1.0"
done
export PAIRED_CONSUMER="$consumer"
export PAIRED_SERVICE="$consumer:$upstream/registry_legacy"
export PYTHONPATH="$consumer:$registry:$registry/tests_admission:$registry/tests_published:$registry/tests_ledger:$registry/tests_trust:$c/source-projection/v0.1.0:$c/source-projection/v0.2.0:$c/build-provenance/v0.2.0"
if [[ "${5:-}" == --target-review ]]; then
    : "${RGD_TARGET_WORK:?}"
    target="$(cd "${RGD_TARGET_CORE:?}" && pwd)"
    test "$(git -C "$target" rev-parse HEAD)" = 549d802b2bbdccb3083eaa8b279f75ae3efdb014
    git -C "$target" diff --exit-code HEAD -- contracts
    test -z "$(git -C "$target" ls-files --others -- contracts)"
    for name in module-publication publication-trust; do
        diff -qr "$target/contracts/$name/v0.1.0" "$c/$name/v0.1.0"
    done
    contract="$target/contracts/publication-trust/v0.2.0"
    export PYTHONPATH="$PYTHONPATH:$contract"
    export PAIRED_CONSUMER="$PAIRED_CONSUMER:$contract"
    for mode in -B -BO; do
        python "$mode" "$root/tests/test_target_review.py" -v
        if [[ -n "${RGD_PUBLISHER_PROOFS:-}" ]]; then
            origin="$target/contracts/publication-trust/v0.3.0"
            PYTHONPATH="$PYTHONPATH:$origin" PAIRED_CONSUMER="$PAIRED_CONSUMER:$origin" \
                python "$mode" "$root/tests/publisher_replay.py" -v
        fi
    done
    exit 0
fi
for mode in -B -BO; do
    python "$mode" "$root/tests/test_published.py" -v "${@:5}"
    python "$mode" "$root/tests/test_package_closure.py" -v "${@:5}"
done
