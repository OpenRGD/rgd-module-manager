#!/usr/bin/env bash
# D.4F acquisition, D.4G installation and D.4H–J contained CLI commands with Registry #19 test inputs.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
upstream="$(cd "$1" && pwd)"
runner="$(cd "$2" && pwd)"
export PY310="$3" PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
export RGD_TOOL_WHEELS="$runner/acquisition-tools"
work="$(mktemp -d "$runner/cli-replay.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

pin() {
    test "$(git -C "$upstream/$1" rev-parse HEAD)" = "$2"
    git -C "$upstream/$1" diff --exit-code HEAD --
    test -z "$(git -C "$upstream/$1" ls-files --others)"
}
pin core_published a6829a7341213568519210a4ebfd3ae0a0f14f02
pin core_cli d30a2ad489ca8bdc2cb8ac45d3e0251a2988a9ad
pin core_r04 32fd3c2ac5d7766c9871ba10ed938806a41717f1
pin registry_cli 39d751a7a3b0f268807ccf29db184690a213f61e
pin cognition_cli c0a1f4aea9db3a890079e2c3b3014c50870d33ad
pin periph_review 7741790b65da1ebbd3ee1127162ab98bc89e4300
test "$("$PY310" -IBS -c 'import platform; print(platform.python_version())')" = "3.10.22"

core="$upstream/core_published/contracts"
shared="$upstream/core_cli/contracts"
r04="$upstream/core_r04/contracts/source-projection/v0.3.0"
registry="$upstream/registry_cli"
cog="$upstream/cognition_cli"
for version in v0.2.0 v0.3.0; do
    diff -qr "$upstream/core_targets/contracts/publication-trust/$version" "$shared/publication-trust/$version"
done
for name in module-publication publication-trust build-provenance; do
    diff -qr "$core/$name/v0.1.0" "$shared/$name/v0.1.0"
done
for path in catalog_contract.py schemas; do
    diff -qr "$core/release-admission/v0.1.0/$path" "$shared/release-admission/v0.1.0/$path"
done
cmp "$registry/tools/catalog_preview_client.py" "$root/src/rgd_module_manager/preview_client.py"
sed 's/^from tools\.catalog_preview_client import /from .preview_client import /' \
    "$registry/tools/published_reader.py" | cmp - "$root/src/rgd_module_manager/published_reader.py"

bash "$registry/tests_published/prepare_producers.sh" "$upstream/periph_review" "$cog" \
    "$work" "$PY310" "$RGD_TOOL_WHEELS"
export PIP_NO_INDEX=1
build="$shared/build-provenance/v0.3.0"
# The Manager authoring examples mirror Core. Neither is loaded as a grant.
cmp "$build/cli-runtime.example.json" "$root/contracts/cli-runtime/v0.1.0/example.json"
cmp "$build/cli-runtime.schema.json" "$root/contracts/cli-runtime/v0.1.0/cli-runtime.schema.json"
consumer="$root/src:$core/release-admission/v0.2.0"
for name in module-publication release-ledger release-admission module-planning manager-service publication-trust build-provenance; do
    consumer="$consumer:$core/$name/v0.1.0"
done
consumer="$consumer:$core/source-projection/v0.1.0:$core/source-projection/v0.2.0:$core/build-provenance/v0.2.0"
export PAIRED_CONSUMER="$consumer:$shared/publication-trust/v0.2.0:$shared/publication-trust/v0.3.0:$build:$r04"
# Only the disposable producer harness imports the writer, tests or Git checkout.
export RGD_CAPTURE="$registry/tests_projected/independent-preview.json"
export PYTHONPATH="$shared/release-admission/v0.1.0:$PAIRED_CONSUMER:$registry:$registry/tests_admission:$registry/tests_published:$registry/tests_ledger:$registry/tests_trust"
python -B "$build/conformance.py" "$cog" "$work/reference"
for mode in -B -BO; do
    for suite in cli_acquisition wheel_install cli_runtime cli_admission cli_publication; do
        python "$mode" "$root/tests/$suite.py" "$work/observed" "$cog" \
            "$work/reference"/rgd_cognition-*.whl "$work/tools" "$runner/publisher-proofs" \
            "$root" "$upstream/core_published"
    done
done
