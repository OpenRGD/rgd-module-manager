"""Run with the four disposable signed states from Registry #24 and the actual Profile wheels."""
from dataclasses import replace
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

import application_publication as sample
from planning_fixture import fixture_host, fixture_request
from proposal import digest, encode_proposal as encode, parse
from rgd_module_manager import acquisition, application_eligibility as app, catalog, installation, publications

EXE = Path(os.environ["PY310"]).resolve(strict=True)
PIN = digest(EXE.read_bytes())


def write(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


class Acquisition(unittest.TestCase):
    def setUp(self):
        reader = self.reader = sample.Consumer()
        reader.setUp()
        self.addCleanup(reader.doCleanups)
        self.root, self.prefix = reader.root, reader.prefix
        self.host = fixture_host(architecture="x86_64", python_version="3.10.22")
        self.update("reserved")
        self.request = write(self.root / "request.json", encode(fixture_request([sample.KEY])))
        with catalog.provision(self.prefix, reader.config) as ctx:
            lock = ctx["preview_session"].plan(host_raw=ctx["host_raw"], policy_raw=ctx["policy_raw"],
                                               request_raw=self.request.read_bytes())
        self.lock = write(self.root / "lock.json", lock)
        self.dest = self.prefix / acquisition.DIRECTORY / digest(lock)[7:]
        self.name = parse(lock)["releases"][0]["artifact"]["sha256"][7:]
        self.kw = dict(prefix=self.prefix, config=reader.config, request=self.request, lock=self.lock)
        evidence = sample.evidence(self.prefix, reader.config)
        owner = evidence["selection"]
        self.selection = app.Selection(EXE, PIN, self.host["host_id"], owner)
        self.owner = write(self.root / "owner.json", encode(dict(schema_version=app.OWNER,
                                                                 grants_authority=False, **vars(owner))))
        self.source = self.root / "inbox"
        self.folder = self.source / self.name
        self.wheels = self.folder / "wheelhouse"
        for path in (self.source, self.folder, self.wheels):
            path.mkdir(mode=0o700)
        for name, raw in evidence["wheels"].items():
            write(self.wheels / name, raw)
        for key in ("materials", "producer", "lock", "manifest_raw", "selection_raw", "policy_raw",
                    "decision_raw", "resolution_raw"):
            name = {"lock": "requirements.lock", "policy_raw": "release-policy.json",
                    "producer": "producer-materials.json"}.get(key, key.removesuffix("_raw") + ".json")
            write(self.folder / name, evidence[key])
        write(self.folder / "descriptor.json", evidence["descriptor_bytes"]["extensions/on-demand.json"])
        for role, proof in evidence["proofs"].items():
            for kind, raw in proof.items():
                write(self.folder / (role + "." + kind), raw)

    def update(self, phase):
        self.reader.update(phase, host=self.host)

    def tearDown(self):
        self.assertFalse((self.prefix / "modules").exists())
        self.assertFalse(list(self.prefix.glob(".cli-probe-*")))
        self.assertFalse(list((self.prefix / acquisition.DIRECTORY).glob(".pending-*")))
        self.assertFalse({"rgd_registry", "rgd_profile", "openrgd", "tools.application_publication",
                          "rgd_module_manager.jobs", "rgd_module_manager.cli_execution"} & set(sys.modules))

    def acquire(self, **kw):
        return acquisition.acquire(**self.kw, source=self.source, application=replace(self.selection, **kw))

    def recheck(self):
        return acquisition.acquire(**self.kw, application=self.selection)

    def cli(self, *args, reject=False):
        mode = "-BO" if sys.flags.optimize else "-B"
        result = subprocess.run([sys.executable, mode, "-m", "rgd_module_manager.acquisition",
                                 "--prefix", self.prefix, "--catalog-config", self.reader.config,
                                 "--request", self.request, "--lock", self.lock,
                                 "--isolated-application", EXE, "--host-id", self.host["host_id"],
                                 "--interpreter-sha256", PIN, "--application-selection", self.owner, *args],
                                capture_output=True, timeout=60, cwd=self.root)
        self.assertEqual(result.returncode, 2 if reject else 0, result.stderr)
        if reject:
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(os.fsencode(self.root), result.stderr)
        else:
            return parse(result.stdout)

    def test_complete_set_and_independent_recheck(self):
        with patch.object(app, "read_set", side_effect=AssertionError("premature read")):
            with self.assertRaises(ValueError):
                self.acquire()
        self.assertFalse(self.dest.exists())
        self.update("published")
        state = self.prefix / ".rgd-manager-catalog/state.json"
        before = state.read_bytes()
        result = self.cli("--source", self.source)
        self.assertEqual(result, self.acquire())
        self.assertEqual(result["schema_version"], app.FORMAT)
        self.assertEqual(result["publication"]["publication_receipt_sha256"], sample.PINS["receipt_sha256"])
        self.assertEqual(result["producer_lock_sha256"], digest((self.folder / "requirements.lock").read_bytes()))
        self.assertEqual(result["lock_sha256"], digest(self.lock.read_bytes()))
        self.assertEqual(result["interpreter_sha256"], PIN)
        self.assertEqual(result["target"]["python"], "3.10.22")
        self.assertEqual((result["wheel_count"], result["member_count"], result["resource_count"]), (10, 733, 3))
        self.assertTrue(result["candidate_plan_eligible"] and result["publication"]["both_signatures_verified"])
        self.assertTrue(result["package_dependencies_resolved"] and result["empty_environment_verified"])
        self.assertEqual((result["alternative_approval_count"], result["held_document_count"]), (0, 1))
        self.assertEqual(result["pending_alternative_count"], 7)
        self.assertIn("HELD_DEPENDENCY_DOCUMENT", result["reasons"])
        self.assertIn("ALTERNATIVE_DEPENDENCY_TRUST_APPROVAL_REQUIRED", result["reasons"])
        self.assertEqual(result["activation"], "HOLD")
        self.assertEqual(result["installation_eligibility"], "HOLD")
        for key in ("installable", "grants_authority", "isolated_plan_eligible", "installation_performed",
                    "runtime_evaluated", "build_receipt_issued", "operational_approval", "dependency_publishers_verified"):
            self.assertIs(result[key], False)
        with self.assertRaises(ValueError):
            installation.request_from_bytes(encode(result))
        files = [p for p in self.dest.rglob("*") if p.is_file()]
        self.assertEqual(len(files), 23)
        self.assertEqual(result["artifact_set_bytes"], sum(p.stat().st_size for p in files))
        for path in files:
            self.assertEqual(path.read_bytes(), (self.source / path.relative_to(self.dest)).read_bytes())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        shutil.rmtree(self.source)
        self.assertEqual(self.cli("--recheck"), result)
        self.assertEqual(state.read_bytes(), before)
        print("APPLICATION_ACQUIRED", result["wheel_count"], result["artifact_set_bytes"],
              "bytes, empty target, candidate only, installation HOLD", flush=True)

    def test_owner_pins_and_host_scope_are_independent(self):
        self.update("published")
        owner = self.selection.publication
        for field in ("policy_sha256", "decision_sha256", "receipt_sha256", "application_policy_sha256",
                      "companion_policy_sha256", "namespace", "module_id"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.acquire(publication=replace(owner, **{field: digest(b"other")}))
        with self.assertRaises(ValueError):
            self.acquire(host_id="org.example.another")
        with self.assertRaisesRegex(ValueError, "TARGET_INTERPRETER"):
            self.acquire(interpreter_sha256=digest(b"other"))
        with self.assertRaises(ValueError):
            acquisition.acquire(**self.kw, cli=object(), application=self.selection, source=self.source)
        with self.assertRaises(ValueError):
            acquisition.acquire(**self.kw, source=self.source)
        self.cli("--source", self.source, "--cli-policy", "a", "b", reject=True)
        self.owner.write_bytes(encode(dict(parse(self.owner.read_bytes()), grants_authority=True)))
        self.cli("--source", self.source, reject=True)
        self.assertFalse(self.dest.exists())

    def test_closed_inventory_and_no_partial_custody(self):
        self.update("published")
        with patch.object(app.cli_eligibility, "_probe", side_effect=AssertionError("premature probe")):
            for path in sorted(self.wheels.iterdir()):
                data = path.read_bytes()
                path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
                with self.subTest(wheel=path.name), self.assertRaises(ValueError):
                    self.acquire()
                path.write_bytes(data)
            for path in (self.folder / key for key in sorted(app.METADATA)):
                data = path.read_bytes()
                path.write_bytes(data + b" ")
                with self.subTest(proof=path.name), self.assertRaises(ValueError):
                    self.acquire()
                path.write_bytes(data)
            for path in (self.source / "extra", self.folder / "extra", self.wheels / "extra.whl"):
                write(path, b"x")
                with self.assertRaises(ValueError):
                    self.acquire()
                path.unlink()
            path = next(self.wheels.glob("pygments-*.whl"))
            outside = self.root / "other"
            path.rename(outside)
            with self.assertRaises(ValueError):
                self.acquire()
            for link in (path.symlink_to, path.hardlink_to):
                link(outside)
                with self.assertRaises(ValueError):
                    self.acquire()
                path.unlink()
            outside.rename(path)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                self.acquire()
            path.chmod(0o600)
            with path.open("ab") as stream:
                stream.write(b"x")
            with self.assertRaises(ValueError):
                self.acquire()
        self.assertFalse(self.dest.exists())

    def test_no_repair_or_fallback(self):
        self.update("published")
        report = self.acquire()
        path = self.folder / "resolution.json"
        original = path.read_bytes()
        path.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.acquire()
        self.assertEqual(self.recheck(), report)
        path.write_bytes(original)
        retained = next((self.dest / self.name / "wheelhouse").glob("rgd-*.whl"))
        retained.write_bytes(b"changed")
        for operation in (self.recheck, self.acquire):
            with self.assertRaises(ValueError):
                operation()
        self.assertEqual(retained.read_bytes(), b"changed")

    def test_controls_preserve_history_and_disable_custody_reuse(self):
        self.update("published")
        self.acquire()
        for phase in ("withdrawn", "revoked"):
            self.update(phase)
            with patch.object(app, "read_set", side_effect=AssertionError("stale read")):
                for operation in (self.recheck, self.acquire):
                    with self.assertRaises(ValueError):
                        operation()
            self.assertTrue(self.dest.exists())
            row, = publications.inspect(prefix=self.prefix, config=self.reader.config)["entries"]
            self.assertEqual(row["publication_receipt_sha256"], sample.PINS["receipt_sha256"])
            self.assertFalse(row["selectable_as_published"])

    def test_failed_refresh_blocks_retained_bytes(self):
        self.update("published")
        self.acquire()
        with self.assertRaises(ValueError):
            self.reader.update("withdrawn", corrupt=True, host=self.host)
        with patch.object(app, "read_set", side_effect=AssertionError("blocked refresh")):
            with self.assertRaises(ValueError):
                self.recheck()
        self.assertTrue(self.dest.is_dir())

    def test_busy_expired_interrupted_and_uncertain_commit(self):
        self.update("published")
        with catalog.provision(self.prefix, self.reader.config), self.assertRaises(BlockingIOError):
            self.acquire()
        with installation.writer_lock(self.prefix), self.assertRaisesRegex(ValueError, "INSTALL_BUSY"):
            self.acquire()
        with patch.object(acquisition, "_fresh", side_effect=[None, None, ValueError("CATALOG_EXPIRED")]):
            with self.assertRaisesRegex(ValueError, "CATALOG_EXPIRED"):
                self.acquire()
        publish = installation.publish_noreplace
        with patch.object(installation, "publish_noreplace", side_effect=OSError("interrupted")):
            with self.assertRaises(installation.InstallError):
                self.acquire()
        self.assertFalse(self.dest.exists())
        with self.assertRaisesRegex(ValueError, "ARTIFACT_SET_MISSING"):
            self.recheck()

        def lost_ack(stage, dest):
            publish(stage, dest)
            raise OSError("no acknowledgement")

        with patch.object(installation, "publish_noreplace", side_effect=lost_ack) as rename:
            with self.assertRaises(installation.InstallError):
                self.acquire()
            rename.assert_called_once()
        shutil.rmtree(self.source)
        self.assertEqual(self.cli("--recheck")["acquisition"], "VERIFIED")

    def test_changes_during_acquisition_and_recheck(self):
        self.update("published")
        sync = installation.sync_stage
        original = self.request.read_bytes()

        def change_request(stage):
            sync(stage)
            self.request.write_bytes(original + b" ")

        with patch.object(installation, "sync_stage", side_effect=change_request):
            with self.assertRaisesRegex(ValueError, "APPLICATION_INPUT_CHANGED"):
                self.acquire()
        self.assertFalse(self.dest.exists())
        self.request.write_bytes(original)
        self.acquire()
        probe = app.cli_eligibility._probe

        def change_retained(*args):
            result = probe(*args)
            (self.dest / self.name / "decision.json").write_bytes(b"{}")
            return result

        with patch.object(app.cli_eligibility, "_probe", side_effect=change_retained):
            with self.assertRaisesRegex(ValueError, "RETAINED_BYTES_CHANGED"):
                self.recheck()

    def test_lock_drift_and_existing_installation(self):
        self.update("published")
        original = self.lock.read_bytes()
        self.lock.write_bytes(original + b" ")
        with self.assertRaises(ValueError):
            self.acquire()
        self.lock.write_bytes(original)
        (self.prefix / "modules").mkdir(mode=0o700)
        try:
            parent = self.prefix / "modules" / sample.KEY[0]
            parent.mkdir(mode=0o700)
            (parent / sample.KEY[1]).mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, "INSTALL_DESTINATION_EXISTS"):
                self.acquire()
        finally:
            shutil.rmtree(self.prefix / "modules")
        self.assertFalse(self.dest.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
