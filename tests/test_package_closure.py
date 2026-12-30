"""Real signed Registry pair, pre-existing CI wheels and a consumer-only CLI."""
import os
from pathlib import Path
import platform
import runpy
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from packaging.utils import parse_wheel_filename
from planning_fixture import fixture_host
from proposal import digest, encode_proposal as encode, parse
import provenance_fixture
from trust_fixture import build_fixture
import wheel_inspection as wheel

from rgd_module_manager import acquisition, catalog, installation, package_closure, runtime_lock
from rgd_module_manager.artifact_evidence import Rejected
from test_published import PublishedCase, private, write

pack = runpy.run_path(str(wheel.ROOT / "conformance.py"))["pack"]
TOOLS = Path(os.environ["RGD_TOOL_WHEELS"])
MODERN = sys.version_info >= (3, 11)
DEPS = ["packaging"] + (["build", "pyproject_hooks"] if MODERN else [])


def local_host():
    return fixture_host(architecture=platform.machine(), python_version=platform.python_version())


def source_with_requirements(root):
    # Change only the disposable source declaration before git, build,
    # provenance, reservation, publication and TUF signing. No verifier stub.
    inputs = build_fixture(root)
    path = Path(root) / "producer/pyproject.toml"
    extra = """requires-python = ">=3.10"
dependencies = [
  "build==1.3.0; python_version >= '3.11'",
  "packaging==25.0; python_version < '3.11'",
  "not-on-linux==9; sys_platform == 'win32'",
]
"""
    path.write_text(path.read_text().replace("[project]\n", "[project]\n" + extra))
    return inputs


def runtime(directory, names):
    rows = ["# Explicitly selected local runtime"]
    for name in names:
        item, = TOOLS.glob(name + "-*-py3-none-any.whl")
        raw = item.read_bytes()
        write(directory / item.name, raw)
        key, version, _, _ = parse_wheel_filename(item.name)
        rows.append(f"{key}=={version} --hash={digest(raw)}")
    lock = ("\n".join(rows) + "\n").encode()
    write(directory / "runtime.lock", lock)
    return digest(lock)


class PublishedClosure(PublishedCase):
    host = staticmethod(local_host)

    @classmethod
    def setUpClass(cls):
        with patch.object(provenance_fixture, "build_fixture", source_with_requirements):
            super().setUpClass()

    def prepare(self, preview=False):
        if preview:
            folder = self.stage(2, 5, initial=True)
            config = dict(parse(self.cfg.read_bytes()), schema_version=catalog.CONFIG)
            del config["published_sha256"]
            write(self.cfg, encode(config))
            (folder / "published.json").unlink()
            with catalog.provision(self.prefix, self.cfg, bundle=folder, bootstrap=True):
                pass
        else:
            self.start()
        write(self.lock, self.plan())
        self.kw.update(request=self.request, lock=self.lock)
        self.original = acquisition.acquire(**self.kw, source=self.inbox())
        shutil.rmtree(self.root / "inbox")
        self.runtimes = []
        for i, key in enumerate(self.keys):
            root, = [v for k, v in self.materials[key].items() if k.endswith(".whl")]
            folder = private(self.root / f"dependencies-{i}")
            self.runtimes.append((digest(root), runtime(folder, [] if i else DEPS), folder))
        self.params = dict(self.kw, host_id=self.host()["host_id"], runtimes=self.runtimes)

    def cli_args(self):
        return ["--host-id", self.params["host_id"],
                *(arg for item in self.runtimes for arg in ("--runtime", *item))]

    def test_pair_isolated_closures_and_reopen(self):
        self.prepare()
        before = self.state.read_bytes()
        result = self.cli("package_closure", *self.cli_args())
        self.runtimes.reverse()
        self.assertEqual(self.cli("package_closure", *self.cli_args()), result)
        self.assertEqual(result["schema_version"], package_closure.FORMAT)
        self.assertEqual(result["assessment_sha256"], digest(encode(self.original)))
        self.assertTrue(result["host_compatibility_verified"] and result["package_dependencies_resolved"])
        self.assertFalse(result["host_identity_attested"] or result["installation_performed"]
                         or result["package_provenance_verified"])
        self.assertEqual(result["activation"], "HOLD")
        rows = {r["module_id"]: r for r in result["releases"]}
        whole, projected = [rows[k[0]] for k in self.keys]
        self.assertEqual(projected["dependencies"], [])
        self.assertEqual(whole["root"]["active_requirements"], 1)
        self.assertEqual(whole["root"]["inactive_requirements"], 2)
        names = [e["name"] for e in whole["dependencies"]]
        self.assertEqual(names, sorted(n.replace("_", "-") for n in DEPS))
        self.assertEqual(acquisition.acquire(**self.kw), self.original)
        self.assertFalse(self.original["package_dependencies_resolved"])
        self.assertEqual(before, self.state.read_bytes())
        with self.assertRaises(installation.InstallError):
            installation.request_from_bytes(encode(result))
        print("PUBLISHED_CLOSURE", len(rows), result["python_version"], names, result["activation"], flush=True)

    def test_pair_preview_is_insufficient(self):
        self.prepare(preview=True)
        with self.assertRaisesRegex(Rejected, "PUBLICATION_REQUIRED"):
            package_closure.review(**self.params)

    def test_pair_scope_and_local_target(self):
        self.prepare()
        a, b = self.runtimes
        for other in ([a], [b, a, b], [a, a], [(a[0], b[1], b[2]), b]):
            with self.assertRaises(Rejected):
                package_closure.review(**dict(self.params, runtimes=other))
        self.params["host_id"] = "org.example.other"
        with self.assertRaisesRegex(Rejected, "HOST_CONTEXT_MISMATCH"):
            package_closure.review(**self.params)

    def test_pair_time_and_current_disposition(self):
        self.prepare()
        real = runtime_lock.verify

        def expire(*args):
            result = real(*args)
            frozen.return_value = self.x.catalog.expiry
            return result

        with patch.object(catalog, "_now", return_value=catalog._now()) as frozen, \
                patch.object(runtime_lock, "verify", side_effect=expire):
            with self.assertRaisesRegex(Rejected, "CATALOG_EXPIRED"):
                package_closure.review(**self.params)
        for i in (3, 4):
            self.load(self.stage(i, i + 3))
            self.cli("package_closure", *self.cli_args(), reject=True)

    def test_pair_hash_custody_and_exact_directory(self):
        self.prepare()
        _, _, folder = self.runtimes[0]
        path, = folder.glob("packaging-*.whl")
        raw = path.read_bytes()
        write(path, raw + b"bad")
        with self.assertRaisesRegex(Rejected, "PACKAGE_DIGEST"):
            package_closure.review(**self.params)
        path.unlink()
        dest = self.root / "substitute"
        write(dest, raw)
        path.symlink_to(dest)
        self.cli("package_closure", *self.cli_args(), reject=True)
        path.unlink()
        write(path, raw)
        write(folder / "extra", b"no")
        self.cli("package_closure", *self.cli_args(), reject=True)
        (folder / "extra").unlink()
        write(folder / "runtime.lock", b"# changed")
        with self.assertRaisesRegex(Rejected, "RUNTIME_LOCK_DIGEST"):
            package_closure.review(**self.params)


class RuntimeEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.env = runtime_lock.local_target(local_host(), local_host()["host_id"])
        self.source, = TOOLS.glob("packaging-*.whl")
        self.raw = self.source.read_bytes()
        self.files = wheel.read_archive(self.raw)
        self.dist = self.source.name.rsplit("-", 3)[0] + ".dist-info/"
        self.pin = runtime(self.directory, [])

    def check(self, raw=None):
        return runtime_lock.verify(self.source.name, self.raw if raw is None else raw,
                                   self.env, self.directory, self.pin)

    def mutated(self, part, before, after, *, repair=True):
        filename = self.dist + part
        self.assertIn(before, self.files[filename])
        files = dict(self.files)
        files[filename] = files[filename].replace(before, after, 1)
        return pack(files, self.dist + "RECORD", repair)

    def test_pair_host_facts_and_marker_inputs(self):
        for drift in (dict(architecture="wrong"), dict(os="other"), dict(python_version="3.99.0"),
                      dict(supported_wheel_tags=[])):
            with self.subTest(drift=drift), self.assertRaisesRegex(Rejected, "HOST_CONTEXT_MISMATCH"):
                runtime_lock.local_target(dict(local_host(), **drift), local_host()["host_id"])
        self.assertEqual(self.check()["dependencies"], [])
        self.pin = runtime(self.directory, ["pyproject_hooks"])
        with self.assertRaisesRegex(Rejected, "PACKAGE_UNREACHABLE"):
            self.check()

    def test_pair_runtime_lock_language(self):
        row = b"pyproject_hooks==1.2.0 --hash=sha256:" + b"0" * 64
        for bad in (row + b"\n" + row.replace(b"_", b"-"), row.replace(b"==", b">="),
                    row + b" --hash=sha256:" + b"0" * 64, b"-r other", row[:-1]):
            with self.assertRaises(Rejected):
                runtime_lock.pins(bad, digest(bad))

    def test_pair_metadata_tags_record_and_identity(self):
        before = b"Requires-Python: >=3.8"
        for part, old, new, code in (
            ("WHEEL", b"py3-none-any", b"cp312-cp312-linux_x86_64", "PACKAGE_TAG"),
            ("METADATA", b"Name: packaging", b"Name: other", "PACKAGE_IDENTITY"),
            ("METADATA", b"Version: 25.0", b"Version: 25.1", "PACKAGE_IDENTITY"),
            ("METADATA", before, b"Requires-Python: >=4", "PACKAGE_PYTHON_MISMATCH"),
            ("METADATA", before, b"Requires-Python: ,", "PACKAGE_PYTHON_MISMATCH"),
            ("METADATA", before, b"Summary: unknown", "PYTHON_REQUIREMENT_UNDECLARED"),
            ("METADATA", before, b"Requires-External: system", "PACKAGE_METADATA_UNSUPPORTED"),
            ("METADATA", before, b"Dynamic: Requires-Dist", "PACKAGE_METADATA_UNSUPPORTED"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(Rejected, code):
                self.check(self.mutated(part, old, new))
        with self.assertRaisesRegex(wheel.InspectionError, "WHEEL_RECORD_MISMATCH"):
            self.check(self.mutated("METADATA", before, before + b"0", repair=False))

    def test_pair_edges_and_conflicts_on_a_visited_package(self):
        before = b"Requires-Python: >=3.8"
        for edge, code in (
            (b"other", "PACKAGE_MISSING"),
            (b"packaging<24", "PACKAGE_VERSION_CONFLICT"),
            (b"other[extra]", "PACKAGE_EXTRA"),
            (b"other @ https://example.invalid/x.whl", "PACKAGE_REFERENCE"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(Rejected, code):
                self.check(self.mutated("METADATA", before, before + b"\nRequires-Dist: " + edge))
        # A self-edge still checks the exact version and must terminate.
        updated = self.mutated("METADATA", before, before + b"\nRequires-Dist: packaging>=24")
        self.assertEqual(self.check(updated)["root"]["active_requirements"], 1)

    def test_pair_missing_transitive_and_conflicting_constraints(self):
        if not MODERN:
            # build also needs tomli on Python 3.10. Exercise the missing
            # active marker without adding a new download or native profile.
            self.pin = runtime(self.directory, ["packaging", "pyproject_hooks"])
            source, = TOOLS.glob("build-*.whl")
            with self.assertRaisesRegex(Rejected, "PACKAGE_MISSING"):
                runtime_lock.verify(source.name, source.read_bytes(), self.env, self.directory, self.pin)
            return
        self.pin = runtime(self.directory, ["packaging"])
        source, = TOOLS.glob("build-*.whl")
        with self.assertRaisesRegex(Rejected, "PACKAGE_MISSING"):
            runtime_lock.verify(source.name, source.read_bytes(), self.env, self.directory, self.pin)
        self.pin = runtime(self.directory, ["packaging", "pyproject_hooks"])
        files = wheel.read_archive(source.read_bytes())
        meta, = [k for k in files if k.endswith("/METADATA")]
        files[meta] = files[meta].replace(b"\n\n", b"\nRequires-Dist: packaging<25\n\n", 1)
        updated = pack(files, meta.removesuffix("METADATA") + "RECORD", True)
        with self.assertRaisesRegex(Rejected, "PACKAGE_VERSION_CONFLICT"):
            runtime_lock.verify(source.name, updated, self.env, self.directory, self.pin)


if __name__ == "__main__":
    unittest.main()
