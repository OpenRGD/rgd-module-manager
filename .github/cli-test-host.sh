# Source only in the two disposable Ubuntu Actions test steps.
# Never modify an installed profile or the machine-wide userns restriction.
# https://documentation.ubuntu.com/release-notes/24.04/
set -euo pipefail
test "$GITHUB_ACTIONS" = true
test "$RUNNER_ENVIRONMENT" = github-hosted
test "$RUNNER_OS" = Linux
test "$(id -u)" != 0
test "$(stat -c %u /usr/bin/bwrap)" = 0
test "$(dpkg-query -S /usr/bin/bwrap)" = 'bubblewrap: /usr/bin/bwrap'

cli_test_profile() {
    sudo /usr/sbin/apparmor_parser "$1" <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>
profile openrgd-ci-bwrap /usr/bin/bwrap flags=(unconfined) {
    userns,
}
PROFILE
}

restriction=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
if [[ -r "$restriction" && $(<"$restriction") == 1 ]]; then
    cli_test_profile -a
    trap 'cli_test_profile -R' EXIT
    echo "Temporary Ubuntu userns profile for /usr/bin/bwrap"
fi
