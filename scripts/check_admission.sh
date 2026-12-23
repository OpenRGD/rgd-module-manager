#!/usr/bin/env bash
# Lab only. Use audited upstream checkouts directly, with no network resolver.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
upstream="$(cd "$1" && pwd)"
core="$upstream/core_current/contracts"
periph="$upstream/periph"
old="$upstream/registry_legacy"
clean_input() {
    local checkout="$1" pin="$2"
    shift 2
    test "$(git -C "$checkout" rev-parse HEAD)" = "$pin"
    git -C "$checkout" diff --exit-code HEAD -- "$@"
    test -z "$(git -C "$checkout" ls-files --others -- "$@")"
}
check_inputs() {
    clean_input "$upstream/core_current" f658019b4c2a31b56303629ac1ae46762e68553c contracts \
        docs/history/extension-architecture/somatic-alignment-review/contracts
    clean_input "$periph" 7741790b65da1ebbd3ee1127162ab98bc89e4300 .
    clean_input "$old" 0268b3748042d04fd3561553616388368881e04a registry rgd_registry
    test "$(git hash-object "$core/identity/principal-binding/v0.1.0/principal_binding.py")" = f61e68a7bb5a3be3e1f85b376088f919d8c3b04f
    test "$(git hash-object "$periph/authorization_candidate/provider_identity.py")" = 14246e84dd40e1fc6e32f6cdfe1ece29e0bd3127
    echo "fd0529859aee9ec32fcc94b68db5398d3ab48d9c3eb1846df61aa33980cb17de  $root/contracts/manager-install/v0.1.0/manager-install.schema.json" | sha256sum --check
}
check_inputs
export PYTHONDONTWRITEBYTECODE=1
lab="$root/labs/admission"
export PYTHONPATH="$root/src:$root/tests:$lab:$old:$core/identity/principal-binding/v0.1.0:$periph"
for component in module-publication module-vocabulary release-ledger release-admission module-planning manager-service; do
    export PYTHONPATH="$PYTHONPATH:$core/$component/v0.1.0"
done
for mode in -B -BO; do
    python "$mode" -m unittest discover -s "$lab" -p 'test_*.py' -v
done
if [[ -n "${2:-}" ]]; then
    TMPDIR=/tmp python -B "$lab/roles.py" "$upstream"
    # The existing cross-UID acceptance exports only non-authorizing requests.
    for mode in source_only build; do
        python -B "$lab/accept.py" "$mode" "$2"
    done
fi
check_inputs
echo PRINCIPAL_BINDING_LAB_ONLY_PASS
