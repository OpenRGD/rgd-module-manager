"""Stock Manager, real disposable TUF keys, independent pinned Registry capture."""
from contextlib import contextmanager, redirect_stderr
from datetime import datetime, timedelta, timezone
import io
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from catalog_contract import AdmissionError
from proposal import digest, encode_proposal as encode, parse
from service_contract import request, validate_response
from test_catalog_preview import preview_metadata
from test_trusted_review import CatalogFixture, sign
from tuf.api.metadata import Metadata, MetaFile
from rgd_module_manager import catalog, catalog_store as store, service
from rgd_module_manager.installation import InstallationEngine
from rgd_module_manager.jobs import JobJournal

VECTOR = parse(Path(os.environ["RGD_CAPTURE"]).read_bytes())
PREVIEW = {"source_kind": "CATALOG_PREVIEW"}
CONFIG = "--catalog-config"
BUNDLE = "--catalog-bundle"
BOOT = "--catalog-bootstrap"
RECOVER = "--catalog-recover"


def write(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)


class Base(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.prefix = self.root / "prefix"
        self.prefix.mkdir(mode=0o700)
        self.engine = InstallationEngine(self.prefix)
        self.journal = JobJournal.initialize(self.engine)
        self.state = self.prefix / store.DIRECTORY / "state.json"
        self.sock = self.root / "manager.sock"
        self.cfg = self.root / "config.json"
        self.owner = CatalogFixture()
        self.base = ["--prefix", str(self.prefix), "--socket", str(self.sock)]
        self.first = self.stage(0, 1, initial=True)
        self.restart = [CONFIG, str(self.cfg)]

    def stage(self, index, version, *, initial=False, **options):
        folder = self.root / uuid4().hex
        folder.mkdir(mode=0o700)
        raw = encode(VECTOR["views"][index]["catalog"])
        self.assertEqual(digest(raw), VECTOR["views"][index]["sha256"])
        data = preview_metadata(self.owner, raw, version, **options)
        write(folder / "catalog.json", raw)
        if initial:
            write(folder / "root.json", self.owner.bootstrap)
        for role in ("timestamp", "snapshot", "targets"):
            name = role + ".json"
            write(folder / name, data[name if role == "timestamp" else f"{version}.{name}"])
        write(self.cfg, encode(dict(schema_version=catalog.CONFIG, grants_authority=False,
            host=VECTOR["host"], policy=VECTOR["policy"], root_sha256=digest(self.owner.bootstrap),
            timestamp_sha256=digest(data["timestamp.json"]), catalog_sha256=digest(raw))))
        return [CONFIG, str(self.cfg), BUNDLE, str(folder)] + ([BOOT] if initial else [])


class Local(Base):
    def launch(self, args, *, reject=False):
        # Only the OS listener is replaced. Drive the actual CLI and wire ABI.
        with patch("rgd_module_manager.transport.UnixServer") as server, redirect_stderr(io.StringIO()) as err:
            ret = service.main(self.base + args)
        if reject:
            server.assert_not_called()
            self.assertEqual((ret, err.getvalue()), (2, "MANAGER_SERVICE_UNAVAILABLE\n"))
        else:
            self.assertEqual((ret, err.getvalue()), (0, ""))
            server.assert_called_once()
            return server.call_args.args[1]

    def rpc(self, instance, method, params, error=None):
        q = request(uuid4().hex, method, params)
        reply = validate_response(q, instance.handle(q))
        self.assertEqual(reply["error"], {"code": error} if error else None)
        self.assertFalse(reply["grants_authority"])
        return reply["result"]

    def test_independent_lock_reopen_without_bundle_and_legacy_separation(self):
        before = self.journal.path.read_bytes()
        default = self.launch([])
        self.rpc(default, "discovery.list", PREVIEW, "SOURCE_UNAVAILABLE")
        first = self.launch(self.first)
        original = self.state.read_bytes()
        shutil.rmtree(self.first[3])
        second = self.launch(self.restart)
        self.assertNotEqual(first.instance_id, second.instance_id)
        self.assertEqual(self.state.read_bytes(), original)
        for instance in (first, second):
            desc = self.rpc(instance, "manager.describe", {})
            self.assertFalse(desc["mutation_supported"])
            self.assertEqual(desc["preview_snapshot_sha256"], VECTOR["views"][0]["sha256"])
            plan = self.rpc(instance, "planning.preview", dict(
                catalog_sha256=desc["preview_snapshot_sha256"], request=VECTOR["request"]))
            self.assertEqual(plan["lock_sha256"], VECTOR["lock_sha256"])
            self.assertFalse(plan["lock"]["installable"])
            self.assertEqual(self.rpc(instance, "discovery.list", {"source_kind": "LEGACY_LOCAL"}),
                             self.rpc(default, "discovery.list", {"source_kind": "LEGACY_LOCAL"}))
        self.assertEqual(before, self.journal.path.read_bytes())

    def test_retained_tombstones_and_higher_signed_rollback(self):
        self.launch(self.first)
        for i, label in ((1, "WITHDRAWN"), (2, "REVOKED")):
            self.launch(self.stage(i, i + 1))
            s = self.launch(self.restart)
            rows = self.rpc(s, "discovery.list", PREVIEW)["entries"]
            self.assertEqual([x["catalog_state"] for x in rows], [label])
            for n, err in ((0, "CATALOG_CHANGED"), (i, "PLAN_REJECTED")):
                self.rpc(s, "planning.preview", dict(catalog_sha256=VECTOR["views"][n]["sha256"],
                                                    request=VECTOR["request"]), err)
        rollback = self.stage(0, 4)
        with self.assertRaisesRegex(AdmissionError, "CATALOG_CHECKPOINT_ROLLBACK"):
            with catalog.provision(self.prefix, self.cfg, bundle=rollback[3]):
                self.fail("rollback")
        self.launch(self.restart, reject=True)
        self.launch(self.stage(2, 5) + [RECOVER])
        self.assertEqual(self.journal.list(), [])

    def test_rejected_targets_preserve_advanced_timestamp_and_snapshot(self):
        self.launch(self.first)
        self.launch(self.stage(1, 7, bad_signer=True), reject=True)
        saved = self.cfg.read_bytes()
        self.launch(self.stage(0, 2) + [RECOVER], reject=True)
        self.launch(self.stage(0, 6) + [RECOVER], reject=True)
        self.launch(self.stage(1, 8), reject=True)
        self.launch(self.restart, reject=True)
        self.launch(self.stage(1, 8) + [RECOVER])
        write(self.cfg, saved)
        self.launch(self.restart, reject=True)

    def test_scope_and_trust_pin_are_immutable(self):
        self.launch(self.first)
        config = self.cfg.read_bytes()
        self.launch(self.first, reject=True)
        for key in ("ledger_id", "catalog_id", "host_id", "root_sha256", "timestamp_sha256", "catalog_sha256"):
            c = parse(config)
            if key == "host_id":
                c["host"][key] = c["policy"][key] = "io.example.other"
            elif key in ("ledger_id", "catalog_id"):
                c["policy"][key] = str(uuid4()) if key == "ledger_id" else "io.example.other"
            else:
                c[key] = digest(b"other")
            write(self.cfg, encode(c))
            self.launch(self.restart, reject=True)
        write(self.cfg, config)
        self.launch(self.restart)

    def test_reject_unauthenticated_or_expired_bootstrap(self):
        for bad in (dict(bad_signer=True), dict(expired=True), dict(delegated=True), dict(missing=True)):
            self.launch(self.stage(0, 1, initial=True, **bad), reject=True)
            self.assertFalse(self.state.parent.exists())
        self.launch(self.stage(0, 1, initial=True))

    def test_equal_version_does_not_mask_wrong_metadata(self):
        self.launch(self.first)
        args = self.stage(0, 1)
        path = Path(args[3]) / "targets.json"
        write(path, path.read_bytes() + b" ")
        self.launch(args, reject=True)
        self.launch(self.stage(1, 2) + [RECOVER])

    def test_new_timestamp_cannot_rebind_same_snapshot_version(self):
        self.launch(self.first)
        args = self.stage(0, 1)
        path = Path(args[3]) / "timestamp.json"
        stamp = Metadata.from_bytes(path.read_bytes()).signed
        stamp.version = 2
        stamp.snapshot_meta = MetaFile.from_data(1, b"wrong", ["sha256"])
        data = sign(stamp, self.owner.keys["timestamp"])
        write(path, data)
        write(self.cfg, encode(dict(parse(self.cfg.read_bytes()), timestamp_sha256=digest(data))))
        self.launch(args, reject=True)
        self.launch(self.stage(1, 3) + [RECOVER])

    def test_persistent_metadata_requires_real_signature_even_with_recomputed_checksum(self):
        self.launch(self.first)
        config, scope, _, _ = catalog._configuration(self.cfg, self.prefix)
        _, _, files = store.load(self.state.parent, scope)
        files["timestamp"] = sign(Metadata.from_bytes(files["timestamp"]).signed, self.owner.keys["other"])
        store.publish(self.state.parent, scope, files, "ready")
        write(self.cfg, encode(dict(config, timestamp_sha256=digest(files["timestamp"]))))
        self.launch(self.restart, reject=True)

    def test_rejected_disk_commit_leaves_pending_and_no_listener(self):
        self.launch(self.first)
        update = self.stage(1, 2)
        publish = store.publish

        def fail_commit(directory, scope, files, phase, attempt=None):
            if phase == "ready":
                raise OSError("storage failure")
            return publish(directory, scope, files, phase, attempt)

        with patch.object(store, "publish", side_effect=fail_commit):
            self.launch(update, reject=True)
        self.launch(self.restart, reject=True)
        self.launch(update + [RECOVER])

    def crash(self, args, point):
        # Terminate a separate interpreter without unwinding any contexts.
        script = """
import os, sys
from rgd_module_manager import catalog_store as store, service
publish = store.publish
def cut(directory, scope, files, phase, attempt=None):
    if phase == "ready" and sys.argv[1] == "before":
        os._exit(73)
    publish(directory, scope, files, phase, attempt)
    if phase == "ready":
        os._exit(74)
store.publish = cut
raise SystemExit(service.main(sys.argv[2:]))
"""
        run = subprocess.run([sys.executable, "-BO" if sys.flags.optimize else "-B", "-c",
                              script, point, *self.base, *args], timeout=20)
        self.assertEqual(run.returncode, 73 if point == "before" else 74)
        self.assertFalse(self.sock.exists())

    def test_interrupted_refresh_requires_exact_replay(self):
        self.launch(self.first)
        original = self.cfg.read_bytes()
        update = self.stage(1, 2)
        new = self.cfg.read_bytes()
        self.crash(update, "before")
        write(self.cfg, original)
        self.launch(self.restart, reject=True)
        self.launch(self.first, reject=True)
        self.launch(self.stage(2, 3) + [RECOVER], reject=True)
        write(self.cfg, new)
        self.launch(update, reject=True)
        self.launch(update + [RECOVER])
        self.launch(update + [RECOVER], reject=True)
        self.launch(self.restart)

    def test_interruption_after_publication_never_uses_old_snapshot(self):
        self.launch(self.first)
        original = self.cfg.read_bytes()
        self.crash(self.stage(2, 3), "after")
        s = self.launch(self.restart)
        self.assertEqual(self.rpc(s, "discovery.list", PREVIEW)["entries"][0]["catalog_state"], "REVOKED")
        write(self.cfg, original)
        self.launch(self.restart, reject=True)

    def test_corruption_missing_state_and_prefix_copy_cannot_reset(self):
        self.launch(self.first)
        raw = self.state.read_bytes()
        write(self.state, raw[:-10])
        self.launch(self.restart, reject=True)
        self.launch(self.stage(1, 2) + [RECOVER], reject=True)
        self.state.unlink()
        self.launch(self.first, reject=True)
        write(self.state, raw)
        self.stage(0, 1)
        other = self.root / "other"
        shutil.copytree(self.prefix, other)
        with self.assertRaises(store.CatalogError):
            with catalog.provision(other, self.cfg):
                self.fail("transplanted state")

    def test_exclusive_owner_through_service_lifetime(self):
        with catalog.provision(self.prefix, self.cfg, bundle=self.first[3], bootstrap=True):
            self.launch(self.restart, reject=True)
        self.launch(self.restart)

    def test_expiry_during_dispatch_latches_without_blocking_legacy_or_jobs(self):
        s = self.launch(self.first)
        with patch.object(catalog, "_now", side_effect=[datetime.now(timezone.utc), self.owner.expiry]):
            self.rpc(s, "discovery.list", PREVIEW, "SOURCE_UNAVAILABLE")
        self.rpc(s, "manager.describe", {}, "SOURCE_UNAVAILABLE")
        self.rpc(s, "planning.preview", dict(catalog_sha256=VECTOR["views"][0]["sha256"],
                                             request=VECTOR["request"]), "SOURCE_UNAVAILABLE")
        self.rpc(s, "discovery.list", {"source_kind": "LEGACY_LOCAL"})
        self.rpc(s, "jobs.list", {"after_job_id": None, "limit": 1})
        with patch.object(catalog, "_now", return_value=self.owner.expiry):
            self.launch(self.restart, reject=True)

    def test_clock_regression_disables_preview(self):
        s = self.launch(self.first)
        with patch.object(catalog, "_now", return_value=datetime.now(timezone.utc) - timedelta(seconds=1)):
            self.rpc(s, "discovery.list", PREVIEW, "SOURCE_UNAVAILABLE")
        self.rpc(s, "discovery.list", PREVIEW, "SOURCE_UNAVAILABLE")

    def test_private_regular_files_and_closed_configuration(self):
        config = self.cfg.read_bytes()
        for bad in (config.replace(b'{', b'{"extra":1,', 1),
                    config.replace(b'{', b'{"grants_authority":false,', 1),
                    config.replace(b'"io.example.lab"', b'"io.example.other"', 1),
                    b" " * 65537):
            write(self.cfg, bad)
            self.launch(self.first, reject=True)
        write(self.cfg, config)
        self.cfg.chmod(0o644)
        self.launch(self.first, reject=True)
        self.cfg.chmod(0o600)
        folder = Path(self.first[3])
        name = folder / "catalog.json"
        saved = self.root / "outside"
        name.rename(saved)
        name.symlink_to(saved)
        self.launch(self.first, reject=True)
        name.unlink()
        os.link(saved, name)
        self.launch(self.first, reject=True)
        saved.unlink()
        write(folder / "extra.json", b"{}")
        self.launch(self.first, reject=True)
        self.assertFalse(self.state.exists())
        (folder / "extra.json").unlink()
        self.launch(self.first)
        self.state.rename(saved)
        self.state.symlink_to(saved)
        self.launch(self.restart, reject=True)

    def test_catalog_paths_must_already_be_absolute(self):
        with patch.dict(os.environ, HOME=str(self.root)):
            for path in (".", "~", "../owner"):
                with self.assertRaises(store.CatalogError):
                    store.private(path)
            self.launch([CONFIG, str(self.cfg), BUNDLE, "~/" + Path(self.first[3]).name, BOOT],
                        reject=True)
        self.assertFalse(self.state.exists())

    def test_incomplete_arguments_never_open_listener(self):
        for args in ([BOOT], [RECOVER], [BUNDLE, "dir"], self.first + [RECOVER]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                service.main(self.base + args)
            self.assertEqual(exc.exception.code, 2)
        self.assertFalse(self.state.exists())

    def test_signed_target_substitution_and_wrong_bootstrap_root(self):
        folder = Path(self.first[3])
        write(folder / "root.json", CatalogFixture().bootstrap)
        self.launch(self.first, reject=True)
        write(folder / "root.json", self.owner.bootstrap)
        other = encode(VECTOR["views"][1]["catalog"])
        write(folder / "catalog.json", other)
        write(self.cfg, encode(dict(parse(self.cfg.read_bytes()), catalog_sha256=digest(other))))
        self.launch(self.first, reject=True)
        self.assertFalse(self.state.exists())

    def test_legacy_service_does_not_load_or_require_optional_tuf(self):
        with patch.dict(sys.modules, {"rgd_module_manager.catalog": None, "tuf": None}):
            s = self.launch([])
            self.assertEqual(self.rpc(s, "manager.describe", {})["discovery_sources"], ["LEGACY_LOCAL"])
            self.launch(self.first, reject=True)
        self.assertFalse(self.state.exists())


class Socket(Base):
    """Mandatory in both Linux CI jobs. Separate stock processes, zero producer imports."""
    def command(self, module, *args):
        return [sys.executable, "-BO" if sys.flags.optimize else "-B", "-m",
                "rgd_module_manager." + module, "--socket", str(self.sock), *args]

    @contextmanager
    def serving(self, args):
        command = self.command("service", "--prefix", str(self.prefix), *args)
        with subprocess.Popen(command, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            try:
                end = time.monotonic() + 15
                while not self.sock.exists() and p.poll() is None and time.monotonic() < end:
                    time.sleep(.02)
                self.assertTrue(self.sock.is_socket())
                yield
            finally:
                if p.poll() is None:
                    p.send_signal(signal.SIGINT)
                try:
                    out, err = p.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.communicate()
                    raise
                self.assertEqual((p.returncode, out, err), (0, b"", b""))
                self.assertFalse(self.sock.exists())

    def client(self, *args, error=None):
        p = subprocess.run(self.command("consumer_cli", *args), env=self.env, capture_output=True, timeout=15)
        self.assertEqual(p.returncode, 2 if error else 0, p.stderr)
        reply = parse(p.stdout)
        self.assertEqual(reply["error"], {"code": error} if error else None)
        self.assertFalse(reply["grants_authority"])
        return reply

    def test_stock_service_and_consumer_across_process_restarts(self):
        self.env = dict(os.environ, PYTHONPATH=os.pathsep.join(
            x for x in sys.path if x and "registry_preview" not in x and
            ("/contracts/" in x or x.endswith("/src") or x.endswith("/registry_legacy"))))
        original = self.journal.path.read_bytes()
        req = self.root / "request.json"
        write(req, encode(VECTOR["request"]))
        with self.serving([]):
            self.assertEqual(self.client("describe")["result"]["discovery_sources"], ["LEGACY_LOCAL"])
            self.client("discover", "CATALOG_PREVIEW", error="SOURCE_UNAVAILABLE")
        with self.serving(self.first):
            baseline = self.client("describe")["service_instance_id"]
        shutil.rmtree(self.first[3])
        seen = {baseline}
        for i, label in enumerate(("RESERVED_CANDIDATE", "WITHDRAWN", "REVOKED")):
            args = self.restart if i == 0 else self.stage(i, i + 1)
            with self.serving(args):
                info = self.client("describe")
                self.assertNotIn(info["service_instance_id"], seen)
                seen.add(info["service_instance_id"])
                sha = VECTOR["views"][i]["sha256"]
                self.assertEqual(info["result"]["preview_snapshot_sha256"], sha)
                row, = self.client("discover", "CATALOG_PREVIEW")["result"]["entries"]
                self.assertEqual(row["catalog_state"], label)
                self.assertFalse(row["installable"])
                plan = self.client("plan-preview", sha, str(req), error="PLAN_REJECTED" if i else None)
                if i == 0:
                    self.assertEqual(plan["result"]["lock_sha256"], VECTOR["lock_sha256"])
                    print("INDEPENDENT_LOCK", plan["result"]["lock_sha256"], flush=True)
                else:
                    self.client("plan-preview", VECTOR["views"][0]["sha256"], str(req), error="CATALOG_CHANGED")
        rollback = self.stage(0, 4)
        for args in (rollback, self.restart):
            proc = subprocess.run(self.command("service", "--prefix", str(self.prefix), *args),
                                  env=self.env, capture_output=True, timeout=15)
            self.assertEqual((proc.returncode, proc.stderr), (2, b"MANAGER_SERVICE_UNAVAILABLE\n"))
            self.assertFalse(self.sock.exists())
        with self.serving(self.stage(2, 5) + [RECOVER]):
            self.assertEqual(self.client("jobs")["result"]["jobs"], [])
            row, = self.client("discover", "CATALOG_PREVIEW")["result"]["entries"]
            self.assertEqual(row["catalog_state"], "REVOKED")
        self.assertEqual(original, self.journal.path.read_bytes())


if __name__ == "__main__":
    unittest.main()
