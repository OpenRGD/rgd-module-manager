#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
upstream="$(cd "$1" && pwd)"
core="$upstream/core/contracts"
old="$upstream/registry_legacy"
registry="$upstream/registry_preview"
console="$upstream/console/services/module-agent"
shared="$core/module-publication/v0.1.0:$core/release-ledger/v0.1.0:$core/release-admission/v0.1.0:$core/module-planning/v0.1.0:$core/manager-service/v0.1.0"
export PYTHONDONTWRITEBYTECODE=1
python "$root/scripts/verify_pins.py" "$upstream"
# Legacy uses the actual deployed-code pin and Console source; fixture helper
# functions come from the separately pinned Registry #8 test file.
PYTHONPATH="$root/src:$old:$console:$registry/tests" python "$root/tests/test_legacy.py"
PYTHONPATH="$root/src:$old:$console:$registry/tests" python -O "$root/tests/test_legacy.py"
# Prove consumer import without adding registry, builder or wheel paths.
PYTHONPATH="$root/src:$shared" python "$root/tests/test_preview_isolation.py"
# Real old producer/ledger suite reuses relocated client, not copied tests.
full="$root/src:$shared:$core/publication-trust/v0.1.0:$core/build-provenance/v0.1.0:$registry:$registry/tests_trust:$registry/tests_ledger:$registry/tests_admission"
PYTHONPATH="$full" python "$root/tests/run_preview_conformance.py"
PYTHONPATH="$full" python -O "$root/tests/run_preview_conformance.py"

# Common discovery, consumer-only planning and actual TUF graph inputs.
PYTHONPATH="$root/src:$shared:$old:$registry/tests" python "$root/tests/test_planning_legacy.py"
PYTHONPATH="$root/src:$shared:$old:$registry/tests" python -O "$root/tests/test_planning_legacy.py"
PYTHONPATH="$root/src:$shared" python "$root/tests/test_planning_isolation.py"
PYTHONPATH="$full" python "$root/tests/run_planning_conformance.py"
PYTHONPATH="$full" python -O "$root/tests/run_planning_conformance.py"
PYTHONPATH="$shared" python "$core/module-planning/v0.1.0/conformance.py"

# Legacy installation candidate (actual filesystem, synthetic fetch/build).
PYTHONPATH="$root/src:$shared:$old:$registry/tests:$root/tests" python "$root/tests/test_installation.py"
PYTHONPATH="$root/src:$shared:$old:$registry/tests:$root/tests" python -O "$root/tests/test_installation.py"

# Durable local job and passive lifecycle candidates.
PYTHONPATH="$root/src:$shared:$old:$registry/tests:$root/tests" python "$root/tests/test_jobs.py"
PYTHONPATH="$root/src:$shared:$old:$registry/tests:$root/tests" python -O "$root/tests/test_jobs.py"
PYTHONPATH="$root/src:$shared:$old:$registry/tests:$root/tests" python "$root/tests/test_lifecycle.py"
PYTHONPATH="$root/src:$shared:$old:$registry/tests:$root/tests" python -O "$root/tests/test_lifecycle.py"

# Exercise the integrated catalog independently of the deployed legacy checkout.
for mode in -B -BO; do
    REGISTRY_UNDER_TEST="$registry" PYTHONPATH="$root/src:$shared:$registry" \
        python "$mode" "$root/tests/test_consolidated_registry.py"
done

# Actual local service and consumer; no mutation API.
PYTHONPATH="$old:$full:$root/tests:$registry/tests" python "$root/tests/test_service.py"
PYTHONPATH="$old:$full:$root/tests:$registry/tests" python -O "$root/tests/test_service.py"
for mode in -B -BO; do
    PYTHONPATH="$old:$full:$root/tests:$registry/tests" python "$mode" "$root/tests/test_console_transport.py"
    PYTHONPATH="$old:$full:$root/tests:$registry/tests" python "$mode" "$root/tests/test_operations.py"
    PYTHONPATH="$old:$full:$root/tests:$registry/tests" python "$mode" "$root/tests/test_transport_budget.py"
done
PYTHONPATH="$shared" python "$core/manager-service/v0.1.0/conformance.py"
