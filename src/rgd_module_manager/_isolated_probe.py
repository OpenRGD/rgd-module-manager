"""Invoked only by the owner review in a newly created, empty target venv."""


def main():
    import importlib.metadata
    import importlib.util
    import json
    import os
    from pathlib import Path
    import platform
    import site
    import sys
    import sysconfig

    root, executable, packaging_init = map(Path, sys.argv[1:])
    if not (sys.flags.isolated and sys.flags.dont_write_bytecode and sys.flags.ignore_environment
            and not site.ENABLE_USER_SITE and sys.version_info.releaselevel == "final"
            and sys.implementation.name == "cpython" and sys.platform == "linux"
            and Path(sys.prefix) == root and sys.prefix != sys.base_prefix
            and Path(sys.executable).samefile(executable)
            and not list(importlib.metadata.distributions())):
        raise SystemExit("TARGET_ENVIRONMENT")
    for kind in ("purelib", "platlib"):
        folder = Path(sysconfig.get_path(kind)).resolve(strict=True)
        if not folder.is_relative_to(root) or any(folder.iterdir()):
            raise SystemExit("TARGET_SITE")
    for name in sys.path:
        path = Path(name).resolve()
        if path.is_relative_to(root):
            continue
        if not path.is_relative_to(Path(sys.base_prefix).resolve()) or (
                {"site-packages", "dist-packages"} & set(path.parts)):
            raise SystemExit("TARGET_PATH")

    # Load only the pinned reviewer's pure packaging reader. Neither its
    # site directory nor any submitted wheel is added to the target path.
    spec = importlib.util.spec_from_file_location("packaging", packaging_init)
    package = importlib.util.module_from_spec(spec)
    sys.modules["packaging"] = package
    spec.loader.exec_module(package)
    from packaging.tags import sys_tags

    print(json.dumps(dict(python=platform.python_version(), architecture=platform.machine(),
                          soabi=sysconfig.get_config_var("SOABI"), libc=os.confstr("CS_GNU_LIBC_VERSION"),
                          packaging=package.__version__, tags=sorted({str(t) for t in sys_tags()}))))


if __name__ == "__main__":
    main()
