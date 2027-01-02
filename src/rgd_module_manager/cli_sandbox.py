"""Fixed Linux x86-64 on-demand status sandbox. No unsandboxed fallback."""
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import time

from proposal import digest, encode_proposal as encode
from .installation import require, sha_ok

WRAPPER = Path("/usr/bin/bwrap")
WORKER = Path(__file__).with_name("_cli_worker.py").resolve()
LIB = Path("/lib/x86_64-linux-gnu")
LIBS = ("libc.so.6", "libm.so.6", "libdl.so.2", "libutil.so.1", "libpthread.so.0",
        "libgcc_s.so.1", "librt.so.1", "libseccomp.so.2", "libffi.so.8", "libz.so.1",
        "libuuid.so.1", "libcrypto.so.3", "libssl.so.3", "libexpat.so.1",
        "libbz2.so.1.0", "liblzma.so.5")
TIMEOUT = 8
OUTPUT = 16384
READY = b"READY\n"


def _limits():
    return dict(schema_version="openrgd.cli-readonly-linux.v0.1-candidate",
                wall_seconds=TIMEOUT, cpu_seconds=3, address_space_mib=384, output_bytes=OUTPUT,
                network=False, subprocesses=False, writable_filesystem=False)


def valid_profile(value):
    """Audit historical limits and pins without requiring a live host or previous tools."""
    keys = {"worker_sha256", "wrapper_sha256"}
    return (type(value) is dict and set(value) == set(_limits()) | keys
            and all(sha_ok(value[k]) for k in keys)
            and all(encode(value[k]) == encode(v) for k, v in _limits().items()))


def profile():
    """The owner provisions bubblewrap, trusted Python, stdlib and system libraries."""
    require(os.uname().machine == "x86_64" and os.geteuid() != 0 and hasattr(os, "pidfd_open")
            and hasattr(signal, "pidfd_send_signal"), "CLI_HOST")
    for path in (WRAPPER, WORKER):
        st = path.lstat()
        require(stat.S_ISREG(st.st_mode) and not st.st_mode & 0o6022, "CLI_TOOL")
    return dict(**_limits(), wrapper_sha256=digest(WRAPPER.read_bytes()), worker_sha256=digest(WORKER.read_bytes()))


def _command(executable, site, entry, version, lease):
    """Only explicit read-only mounts. No /home, /etc, /dev, /proc or host root."""
    short = version.rsplit(".", 1)[0]
    base = executable.parent.parent / "lib"
    stdlib = base / ("python" + short)
    target = "/runtime/lib/python" + short
    args = [WRAPPER, "--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-uts", "--hostname", "openrgd-status",
            "--cap-drop", "ALL", "--new-session", "--die-with-parent", "--sync-fd", str(lease),
            "--clearenv", "--setenv", "LD_LIBRARY_PATH", "/runtime/lib:" + str(LIB), "--chdir", "/"]

    def bind(path, dest):
        args.extend(("--ro-bind", path.resolve(strict=True), dest))

    bind(Path("/lib64/ld-linux-x86-64.so.2"), "/lib64/ld-linux-x86-64.so.2")
    for lib in LIBS:
        bind(LIB / lib, LIB / lib)
    shared = base / f"libpython{short}.so.1.0"
    if shared.exists():
        bind(shared, "/runtime/lib/" + shared.name)
    bind(executable, "/runtime/bin/python")
    bind(stdlib, target)
    # Never expose packages installed into the base interpreter.
    args.extend(("--tmpfs", target + "/site-packages", "--remount-ro", target + "/site-packages"))
    bind(site, "/payload")
    bind(WORKER, "/worker.py")
    return [*args, "--remount-ro", "/", "--", "/runtime/bin/python", "-IBS", "-X", "utf8",
            "/worker.py", entry["name"], entry["target"], version]


def _stop(child, pidfd):
    if child.poll() is None:
        try:
            if pidfd is None:
                child.kill()  # Only the still-owned direct Popen child.
            else:
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass
    child.wait(timeout=2)


def _drain(child, deadline, check, dispatch):
    """Keep both streams bounded. Only the trusted bootstrap can emit READY before dispatch."""
    ready = False
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        for fd in (child.stdout, child.stderr):
            selector.register(fd, selectors.EVENT_READ)
        while selector.get_map() or child.poll() is None:
            if time.monotonic() >= deadline:
                return "TIMEOUT", None
            if not check():
                return "REVOKED", None
            left = deadline - time.monotonic()
            if left <= 0:
                return "TIMEOUT", None
            for key, _ in selector.select(min(0.05, left)):
                block = os.read(key.fd, 4096)
                if not block:
                    selector.unregister(key.fileobj)
                    continue
                if key.fileobj == child.stderr:
                    return "STDERR", None
                output.extend(block)
                if len(output) > OUTPUT:
                    return "OUTPUT_LIMIT", None
                if not ready:
                    if not READY.startswith(output):
                        return "BOOT_FAILED", None
                    if output == READY:
                        if time.monotonic() >= deadline:
                            return "TIMEOUT", None
                        dispatch()
                        # Journal sync and the last policy read can consume the budget.
                        if not check():
                            return "DISPATCH_DENIED", None
                        if time.monotonic() >= deadline:
                            return "TIMEOUT", None
                        require(child.stdin.write(b"1") == 1, "CLI_GATE")
                        child.stdin.close()
                        ready = True
                        output.clear()
        if not ready or child.returncode != 0:
            return "EXIT_ERROR", None
        if time.monotonic() >= deadline:
            return "TIMEOUT", None
        return "EXITED", bytes(output)


def supervise(executable, site, entry, version, lease, check, dispatch):
    """The lifetime file lock also passes to the namespace supervisor, never to the module."""
    args = _command(executable, site, entry, version, lease)
    deadline = time.monotonic() + TIMEOUT
    child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             cwd="/", env={}, close_fds=True, pass_fds=(lease,), bufsize=0)
    pidfd = None
    try:
        pidfd = os.pidfd_open(child.pid)
        result = _drain(child, deadline, check, dispatch)
    finally:
        try:
            _stop(child, pidfd)
        finally:
            if pidfd is not None:
                os.close(pidfd)
            for stream in (child.stdin, child.stdout, child.stderr):
                stream.close()
    return result
