"""Fail early on an unsupported CI host. There is no payload or release byte."""
from pathlib import Path
import subprocess
import sys
import tempfile

from rgd_module_manager import cli_sandbox as box


def main():
    limits = box.profile()
    with tempfile.TemporaryDirectory() as empty, tempfile.TemporaryFile() as lease:
        args = box._command(Path(sys.argv[1]).resolve(strict=True), Path(empty),
                            dict(name="empty", target="empty:main"), "3.10.22", lease.fileno(), ("status",), limits)
        # Only the trusted bootstrap runs, with an empty /payload. Diagnostics
        # are safe here. The runtime supervisor must still withhold both streams.
        result = subprocess.run(args, cwd="/", env={}, pass_fds=(lease.fileno(),),
                                input=b"", stdout=subprocess.PIPE, timeout=box.TIMEOUT)
        if result.stdout != box.READY or result.returncode != 125:
            raise RuntimeError("CLI_HOST_BOOTSTRAP_FAILED", result.returncode)
    print("CLI_HOST_READY_NO_DISPATCH")


if __name__ == "__main__":
    main()
