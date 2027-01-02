"""Trusted on-demand CLI bootstrap. Runs inside the empty, read-only bubblewrap root only."""
import ctypes as c
import errno
import importlib
import os
import resource
import sys

MAX_CPU_SECONDS = 3
MIN_MEMORY_MIB = 64
MAX_MEMORY_MIB = 384


class Arg(c.Structure):
    _fields_ = [("arg", c.c_uint), ("op", c.c_int), ("value", c.c_uint64), ("mask", c.c_uint64)]


def restrict():
    """Only the calling thread exists. Enforce the filter before exposing site-packages."""
    lib = c.CDLL("libseccomp.so.2")
    lib.seccomp_init.restype = c.c_void_p
    lib.seccomp_rule_add_array.argtypes = [c.c_void_p, c.c_uint, c.c_int, c.c_uint, c.POINTER(Arg)]
    ctx = c.c_void_p(lib.seccomp_init(0x00050000 | errno.EPERM))  # SCMP_ACT_ERRNO
    if not ctx:
        raise RuntimeError()

    def allow(name, rule=None):
        number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
        args = (0, None) if rule is None else (1, c.byref(rule))
        if number < 0 or lib.seccomp_rule_add_array(ctx, 0x7fff0000, number, *args):
            raise RuntimeError()

    try:
        # x86-64. No network/IPC, process creation, signals to peers, exec,
        # device ioctls, filesystem mutation, privilege or namespace changes.
        for name in (
            "read pread64 close lseek fstat newfstatat stat lstat statx getdents64 readlink readlinkat "
            "access faccessat getcwd mmap mprotect munmap mremap brk madvise futex "
            "uname getpid getppid gettid getuid geteuid getgid getegid getrandom clock_gettime gettimeofday "
            "clock_nanosleep nanosleep getrusage rt_sigaction rt_sigprocmask rt_sigreturn sigaltstack "
            "sched_yield exit exit_group"
        ).split():
            allow(name)
        # SCMP_CMP_MASKED_EQ. O_TMPFILE includes O_DIRECTORY.
        forbidden = os.O_ACCMODE | os.O_CREAT | os.O_TRUNC | os.O_APPEND | (os.O_TMPFILE & ~os.O_DIRECTORY)
        allow("openat", Arg(2, 7, forbidden, 0))
        for fd in (1, 2):
            allow("write", Arg(0, 4, fd, 0))  # SCMP_CMP_EQ
        if lib.seccomp_load(ctx):
            raise RuntimeError()
    finally:
        lib.seccomp_release(ctx)


def main():
    name, target, version, cpu, memory, *argv = sys.argv[1:]
    cpu, memory = int(cpu), int(memory)
    if not (1 <= cpu <= MAX_CPU_SECONDS and MIN_MEMORY_MIB <= memory <= MAX_MEMORY_MIB and argv):
        raise RuntimeError()
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and sys.implementation.name == "cpython" and sys.platform == "linux"
            and sys.prefix == "/runtime" and os.uname().machine == "x86_64"
            and sys.version.split()[0] == version and os.geteuid() != 0 and os.getpid() == 2):
        raise RuntimeError()
    os.environ.clear()
    os.closerange(3, 65536)
    for limit, value in ((resource.RLIMIT_AS, memory << 20), (resource.RLIMIT_CPU, cpu),
                         (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0),
                         (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_NPROC, 0)):
        resource.setrlimit(limit, (value, value))
        if resource.getrlimit(limit) != (value, value):
            raise RuntimeError()
    restrict()
    # Verify a harmless syscall outside the allowlist is now denied.
    try:
        os.getsid(0)
    except PermissionError as exc:
        if exc.errno != errno.EPERM:
            raise
    else:
        raise RuntimeError()
    os.write(1, b"READY\n")
    if os.read(0, 1) != b"1":
        os._exit(125)
    # Keep fd 0 at EOF so an import cannot reuse it as a new input stream.
    stdlib = "/runtime/lib/python" + version.rsplit(".", 1)[0]
    sys.path[:] = [stdlib, stdlib + "/lib-dynload", "/payload"]
    sys.argv[:] = [name, *argv]
    module, func = target.split(":")
    loaded = importlib.import_module(module)
    if not os.path.realpath(loaded.__file__).startswith("/payload/"):
        raise RuntimeError()
    return getattr(loaded, func)()


if __name__ == "__main__":
    sys.exit(main())
