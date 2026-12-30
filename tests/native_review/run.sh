#!/usr/bin/env bash
# MOD-DIST-01D.4. Fixed test inputs only. No installation or service launch.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
core="$(cd "$1" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
test "$(git -C "$core" rev-parse HEAD)" = a6829a7341213568519210a4ebfd3ae0a0f14f02
git -C "$core" diff --exit-code HEAD -- contracts
test -z "$(git -C "$core" ls-files --others -- contracts)"

snapshot() {
    local repo="$1" pin="$2" name="$3"
    shift 3
    test "$(git -C "$repo" rev-parse HEAD)" = "$pin"
    mkdir "$work/$name"
    git -C "$repo" archive "$pin" -- "$@" | tar -xf - -C "$work/$name"
}
snapshot "$2" 7741790b65da1ebbd3ee1127162ab98bc89e4300 periph .
snapshot "$3" 2ecefcfae8f4c0b9e477d602ae434e1a9a90e94e cog25 pyproject.toml README.md LICENSE src requirements-ci.txt
snapshot "$4" af6240d110650c55418c3b1c31d1574799397baa cog41 pyproject.toml README.md LICENSE src requirements-ci.txt
cmp "$work/cog25/requirements-ci.txt" "$work/cog41/requirements-ci.txt"
cmp "$work/cog25/pyproject.toml" "$work/cog41/pyproject.toml"
minor="$(python -IB -c 'import sys; print(sys.version_info.minor)')"
case "$minor" in
    12) lock="requirements-host.lock.txt" ;;
    10) lock="requirements-host.py310-linux-x86_64.lock.txt" ;;
    *) exit 2 ;;
esac
cp "$work/periph/$lock" "$work/periph.txt"
python -IB "$here/replay.py" "$core" "$work" prepare
# Test material acquisition is separate from the offline replay. To reuse
# local archives, set PIP_NO_INDEX=1 and PIP_FIND_LINKS to trusted wheel paths.
for owner in cog periph; do
    python -IB -m pip download --only-binary=:all: --require-hashes --no-deps -q \
        -r "$work/$owner.txt" --dest "$work/$owner-deps"
done
export PIP_NO_INDEX=1 SOURCE_DATE_EPOCH=1795824000 PYTHONHASHSEED=0
for owner in cog25 cog41; do
    python -IB -m build --no-isolation --wheel --outdir "$work/$owner-wheel" "$work/$owner" > "$work/$owner.log" \
        || { tail -20 "$work/$owner.log"; exit 1; }
done
if [[ "$minor" == 12 ]]; then
    python -IB "$work/periph/packaging/build_host_wheel.py" --output "$work/periph-wheel"
else
    # Test the 3.12 artifact's refusal. Never weaken the producer's Python range.
    mkdir "$work/periph-wheel"
    cp -- "${5:?supply the reviewed 3.12 PERIPH wheel}" "$work/periph-wheel/"
fi
python -IB "$here/replay.py" "$core" "$work" review
if [[ -n "${RGD_TARGET_CORE:-}" ]]; then
    export RGD_TARGET_WORK="$work"
    bash "$here/../../scripts/check_published.sh" "${RGD_TARGET_UPSTREAM:?}" "$core" \
        "${RGD_TARGET_REGISTRY:?}" "${RGD_TOOL_WHEELS:?}" --target-review
fi
