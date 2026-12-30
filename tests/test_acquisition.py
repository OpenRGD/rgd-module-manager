"""Producer work is confined to these fixtures. CLI subprocesses get consumer paths only."""
from copy import deepcopy
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from proposal import digest, encode_proposal as encode, parse
from catalog_contract import AdmissionError
from planning_contract import PlanningError
from planning_fixture import fixture_catalog, fixture_host, fixture_policy, fixture_request
from provenance import verify_provenance, ProvenanceError
from test_catalog_preview import AdmissionTests, preview_metadata
from test_trusted_review import CatalogFixture
from rgd_module_manager import acquisition as ac, artifact_evidence as evidence, catalog
from rgd_module_manager import catalog_store as store, installation as inst
from rgd_module_manager.jobs import JobJournal


def write(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)


def private(path):
    path.mkdir(mode=0o700)
    return path


class Acquisition(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Reuse the pinned Registry's real wheel, ledger and authorization flow.
        AdmissionTests.setUpClass()
        cls.addClassCleanup(AdmissionTests.doClassCleanups)
        producer = AdmissionTests()
        cls.addClassCleanup(producer.doCleanups)
        producer.setUp()
        producer.reserve()
        cls.snapshot = parse(producer.view())
        cls.proofs = {"proposal.json": producer.prov["submitted_proposal_raw"],
                      "policy.json": producer.prov["policy_raw"],
                      "envelope.json": producer.prov["attestation_raw"],
                      "provenance.json": encode(verify_provenance(**producer.prov)),
                      producer.inputs["filename"]: producer.inputs["artifact_bytes"]["wheel"]}
        producer.dispose("WITHDRAW", 1)
        cls.withdrawn = parse(producer.view())
        producer.dispose("REVOKE", 2)
        cls.revoked = parse(producer.view())

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.prefix = private(self.root / "prefix")
        self.directory = self.prefix / ac.DIRECTORY
        self.owner = CatalogFixture()
        self.cfg = self.root / "config.json"
        self.request = self.root / "request.json"
        self.lock = self.root / "lock.json"
        self.src = private(self.root / "inbox")
        self.kw = dict(prefix=self.prefix, config=self.cfg, request=self.request, lock=self.lock)
        self.admission = self.snapshot["entries"][0]["admission"]
        self.art = self.admission["artifact"]
        self.folder = private(self.src / self.art["sha256"][7:])
        self.wheel = self.folder / self.art["filename"]
        for name, raw in self.proofs.items():
            write(self.folder / name, raw)
        self.enroll(self.snapshot, 1)
        self.dest = self.directory / digest(self.lock.read_bytes())[7:]

    def enroll(self, snapshot, version, host=None):
        data = encode(snapshot)
        meta = preview_metadata(self.owner, data, version)
        bundle = Path(tempfile.mkdtemp(dir=self.root))
        if version == 1:
            write(bundle / "root.json", self.owner.bootstrap)
        write(bundle / "catalog.json", data)
        for k, v in meta.items():
            write(bundle / k.removeprefix(f"{version}."), v)
        keys = [(a["admission"]["module_id"], a["admission"]["module_version"])
                for a in snapshot["entries"]]
        config = dict(schema_version=catalog.CONFIG, grants_authority=False,
                      root_sha256=digest(self.owner.bootstrap), catalog_sha256=digest(data),
                      timestamp_sha256=digest(meta["timestamp.json"]), host=host or fixture_host(),
                      policy=fixture_policy(keys, catalog_id=snapshot["catalog_id"], ledger_id=snapshot["ledger_id"]))
        write(self.cfg, encode(config))
        with catalog.provision(self.prefix, self.cfg, bundle=bundle, bootstrap=version == 1) as ctx:
            if version == 1:
                write(self.request, encode(fixture_request(keys)))
                write(self.lock, ctx["preview_session"].plan(host_raw=ctx["host_raw"],
                      policy_raw=ctx["policy_raw"], request_raw=self.request.read_bytes()))

    def import_set(self):
        return ac.acquire(**self.kw, source=self.src)

    def cli(self, *args, rejected=False):
        cmd = [sys.executable, "-BO" if sys.flags.optimize else "-B", "-m",
               "rgd_module_manager.acquisition", "--prefix", self.prefix, "--catalog-config", self.cfg,
               "--request", self.request, "--lock", self.lock, *args]
        env = dict(os.environ, PYTHONPATH=os.environ["ACQUISITION_PATH"])
        p = subprocess.run(cmd, env=env, cwd=self.root, timeout=20, capture_output=True)
        if rejected:
            self.assertEqual(p.returncode, 2)
            self.assertEqual(p.stdout, b"")
            self.assertRegex(p.stderr, rb"^[A-Z_]+\n$")
        else:
            self.assertEqual((p.returncode, p.stderr), (0, b""))
            return parse(p.stdout)

    def test_cli_no_registry_no_job_or_install_and_exact_recheck(self):
        journal = JobJournal.initialize(inst.InstallationEngine(self.prefix))
        before = journal.path.read_bytes()
        raw_lock = self.lock.read_bytes()
        original = self.cli("--source", self.src)
        self.assertEqual(original["installation_eligibility"], "HOLD")
        self.assertIn("PUBLICATION_NOT_COMMITTED", original["reasons"])
        self.assertIn("WHEEL_INSTALL_PROFILE_UNAVAILABLE", original["reasons"])
        self.assertEqual(original["lock_sha256"], digest(raw_lock))
        for key in ("installable", "installation_performed", "grants_authority",
                    "publication_committed", "host_compatibility_verified", "package_dependencies_resolved"):
            self.assertIs(original[key], False)
        row, = original["releases"]
        self.assertEqual(row["artifact"], self.art)
        self.assertTrue(row["builder_signature_verified"] and row["registry_inspection_matched"])
        self.assertEqual(row["declared_python"], "UNDECLARED")
        self.assertEqual(self.cli("--source", self.src), original)
        shutil.rmtree(self.src)
        self.assertEqual(self.cli("--recheck"), original)
        self.assertEqual(journal.path.read_bytes(), before)
        self.assertEqual(self.lock.read_bytes(), raw_lock)
        self.assertFalse((self.prefix / "modules").exists())
        self.assertNotIn("openrgd_trust_probe", sys.modules)
        with self.assertRaises(inst.InstallError):
            inst.approval_phrase(encode(original))

    def test_wheel_and_each_proof_are_bound_before_custody(self):
        for name, raw in self.proofs.items():
            with self.subTest(name=name):
                write(self.folder / name, bytes([raw[0] ^ 1]) + raw[1:])
                with self.assertRaises((evidence.Rejected, AdmissionError)):
                    self.import_set()
                self.assertFalse(self.directory.exists())
                write(self.folder / name, raw)
        write(self.wheel, self.wheel.read_bytes() + b"x")
        self.cli("--source", self.src, rejected=True)
        self.assertFalse(self.directory.exists())

    def test_invalid_signature_even_if_commitments_are_updated(self):
        # A digest-only implementation would pass these internally consistent links.
        files = self.proofs.copy()
        env = parse(files["envelope.json"])
        sig = env["signatures"][0]["sig"]
        env["signatures"][0]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
        files["envelope.json"] = encode(env)
        sha = digest(files["envelope.json"])
        files["provenance.json"] = encode(dict(parse(files["provenance.json"]), attestation_sha256=sha))
        changed = dict(self.admission, attestation_sha256=sha,
                       provenance_review_sha256=digest(files["provenance.json"]))
        with self.assertRaises(ProvenanceError):
            evidence.assess(changed, files, "3.12.0")

    def test_report_for_different_source_is_rejected(self):
        files = self.proofs.copy()
        files["provenance.json"] = encode(dict(parse(files["provenance.json"]), git_commit="b" * 40))
        changed = dict(self.admission, provenance_review_sha256=digest(files["provenance.json"]))
        with self.assertRaisesRegex(evidence.Rejected, "PROVENANCE_BINDING"):
            evidence.assess(changed, files, "3.12.0")

    def test_complete_inventory_and_private_regular_files_required(self):
        missing = self.folder / "proposal.json"
        missing.unlink()
        with self.assertRaisesRegex(evidence.Rejected, "INVENTORY"):
            self.import_set()
        write(missing, self.proofs[missing.name])
        extra = self.src / "unselected.whl"
        write(extra, b"unexpected")
        with self.assertRaisesRegex(evidence.Rejected, "INVENTORY"):
            self.import_set()
        extra.unlink()
        outside = self.root / "other"
        self.wheel.rename(outside)
        self.wheel.symlink_to(outside)
        with self.assertRaises(store.CatalogError):
            self.import_set()
        self.wheel.unlink()
        os.link(outside, self.wheel)
        with self.assertRaises(store.CatalogError):
            self.import_set()
        outside.unlink()
        self.wheel.chmod(0o644)
        with self.assertRaises(store.CatalogError):
            self.import_set()
        self.assertFalse(self.directory.exists())

    def test_lock_request_policy_and_host_change_reject_before_source_read(self):
        with patch.object(ac, "_read_set", side_effect=AssertionError("premature read")):
            for path in (self.lock, self.request):
                raw = path.read_bytes()
                write(path, raw + b" ")
                with self.assertRaises(PlanningError):
                    self.import_set()
                write(path, raw)
            raw = self.cfg.read_bytes()
            for field, name, value in (("policy", "allow_preview_planning", False),
                                       ("host", "python_version", "3.10.1")):
                c = parse(raw)
                c[field][name] = value
                write(self.cfg, encode(c))
                with self.assertRaises(PlanningError):
                    self.import_set()
        self.assertFalse(self.directory.exists())

    def test_cache_tamper_no_overwrite_or_source_fallback(self):
        self.import_set()
        target = self.dest / self.folder.name / self.wheel.name
        write(target, b"tampered")
        with self.assertRaises(AdmissionError):
            ac.acquire(**self.kw)
        with self.assertRaisesRegex(evidence.Rejected, "RETAINED_BYTES_CHANGED"):
            self.import_set()
        self.assertEqual(target.read_bytes(), b"tampered")

    def test_blocked_refresh_disables_even_retained_set(self):
        self.import_set()
        with self.assertRaises(AdmissionError):
            conflict = deepcopy(self.snapshot)
            conflict["entries"][0]["admission"]["display_name"] = "Conflict"
            self.enroll(conflict, 2)
        with self.assertRaises(store.CatalogError):
            ac.acquire(**self.kw)

    def test_withdrawal_and_revocation_deny_reuse(self):
        self.import_set()
        for v, snapshot in ((2, self.withdrawn), (3, self.revoked)):
            self.enroll(snapshot, v)
            with self.assertRaises(PlanningError):
                ac.acquire(**self.kw)
            with self.assertRaises(PlanningError):
                self.import_set()
            self.assertTrue(self.dest.exists())

    def test_expiry_at_publication_and_failure_before_commit(self):
        with patch.object(ac, "_fresh", side_effect=[None, None, evidence.Rejected("CATALOG_EXPIRED")]):
            with self.assertRaisesRegex(evidence.Rejected, "CATALOG_EXPIRED"):
                self.import_set()
        self.assertFalse(self.dest.exists())
        with patch.object(inst, "publish_noreplace", side_effect=OSError("interruption")):
            with self.assertRaises(inst.InstallError):
                self.import_set()
        self.assertFalse(self.dest.exists())
        with self.assertRaisesRegex(evidence.Rejected, "ARTIFACT_SET_MISSING"):
            ac.acquire(**self.kw)
        self.import_set()

    def test_lost_ack_after_commit_requires_full_recheck(self):
        publish = inst.publish_noreplace

        def lose_ack(stage, dest):
            publish(stage, dest)
            raise OSError("no acknowledgement")

        with patch.object(inst, "publish_noreplace", side_effect=lose_ack):
            with self.assertRaises(inst.InstallError):
                self.import_set()
        self.assertTrue(self.dest.is_dir())
        shutil.rmtree(self.src)
        self.assertEqual(ac.acquire(**self.kw)["installation_eligibility"], "HOLD")

    def test_concurrent_reader_and_install_writer_excluded(self):
        with catalog.provision(self.prefix, self.cfg):
            with self.assertRaises(BlockingIOError):
                self.import_set()
        with inst.writer_lock(self.prefix):
            with self.assertRaisesRegex(inst.InstallError, "INSTALL_BUSY"):
                self.import_set()
        self.assertFalse(self.directory.exists())

    def test_two_releases_are_acquired_together_with_projected_evidence(self):
        projected, files = projected_materials(self.root)

        def key(a):
            return a["module_id"], a["module_version"]

        admissions = {key(a): a for a in (self.admission, projected)}
        # Synthetic combination only. Neither upstream ledger is rewritten.
        snapshot = fixture_catalog({k: [] for k in admissions})
        for row in snapshot["entries"]:
            a = row["admission"]
            material = admissions[key(a)]
            for field in ("artifact", "manifest_sha256", "inspection_sha256", "display_name",
                          "functional_roles", *evidence.PROOFS.values()):
                a[field] = material[field]
        self.prefix = self.kw["prefix"] = private(self.root / "multi")
        self.directory = self.prefix / ac.DIRECTORY
        self.enroll(snapshot, 1, fixture_host(python_version="3.9.9"))
        with self.assertRaisesRegex(evidence.Rejected, "INVENTORY"):
            self.import_set()
        folder = private(self.src / projected["artifact"]["sha256"][7:])
        for name, raw in files.items():
            write(folder / name, raw)
        write(folder / "envelope.json", self.proofs["envelope.json"])
        with self.assertRaisesRegex(evidence.Rejected, "EVIDENCE_DIGEST"):
            self.import_set()
        self.assertFalse(self.directory.exists())
        write(folder / "envelope.json", files["envelope.json"])
        result = self.cli("--source", self.src)
        self.assertEqual(len(result["releases"]), 2)
        self.assertIn("PYTHON_VERSION_MISMATCH", result["reasons"])
        self.assertEqual(result["installation_eligibility"], "HOLD")
        self.assertEqual(self.cli("--recheck"), result)
        selected = next(row["admission"] for row in snapshot["entries"]
                        if key(row["admission"]) == key(projected))
        self.assertEqual(evidence.assess(selected, files, "3.12.0")["declared_python"], "MATCH")
        print("PROJECTED_AND_WHOLE_TREE_VERIFIED", projected["artifact"]["sha256"], flush=True)

    def test_declared_python_is_distinct_from_package_closure(self):
        headers = evidence.wheel.read_headers(
            b"Requires-Python: >=3.12,<3.13\nRequires-Dist: a==1\nRequires-Dist: b; python_version < '3.10'\n")
        result = evidence._requirements(headers, "3.12.0")
        self.assertEqual(result["requires_dist_count"], 2)
        self.assertEqual(result["declared_python"], "MATCH")
        self.assertEqual(evidence._requirements(headers, "3.10.0")["declared_python"], "MISMATCH")
        headers = evidence.wheel.read_headers(b"Requires-Python: >=3.10\nRequires-Python: >=3.12\n")
        with self.assertRaises(evidence.wheel.InspectionError):
            evidence._requirements(headers, "3.12.0")

    def test_tampered_staging_and_excess_aggregate_fail_closed(self):
        sync = inst.sync_stage

        def tamper(path):
            sync(path)
            write(path / self.folder.name / "proposal.json", b"{}")

        with patch.object(inst, "sync_stage", side_effect=tamper):
            with self.assertRaisesRegex(evidence.Rejected, "STAGED_BYTES_CHANGED"):
                self.import_set()
        self.assertFalse(self.dest.exists())
        with patch.object(ac, "MAX_TOTAL", self.art["size_bytes"]):
            with self.assertRaisesRegex(evidence.Rejected, "ARTIFACT_SET_LIMIT"):
                self.import_set()
        self.assertFalse(self.dest.exists())

    def test_explicit_reimport_must_verify_the_incoming_copy(self):
        self.import_set()
        write(self.wheel, b"wrong")
        with self.assertRaises(AdmissionError):
            self.import_set()
        self.assertFalse(ac.acquire(**self.kw)["installable"])


def projected_materials(root):
    """Use Core's real build in CI or the separate original 01C evidence for local replay."""
    if "RGD_CAPTURE_EVIDENCE" in os.environ:
        d = Path(os.environ["RGD_CAPTURE_EVIDENCE"])
        raw = (d / "reserved/catalog.json").read_bytes()
        if digest(raw) != "sha256:a199aadba0dc258bc89c83ac6e2687ae6406d369bf9b2a426950a21a417decfd":
            raise ValueError("Unexpected 01C capture")
        admission = parse(raw)["entries"][0]["admission"]
        files = {k: (d / "proof" / k).read_bytes() for k in evidence.PROOFS}
        name = admission["artifact"]["filename"]
        files[name] = (d / name).read_bytes()
        return admission, files

    import projected_fixture as fixture
    import projected_build as verifier
    sample = fixture.sample(root, fixture.archives(os.environ["RGD_TOOL_WHEELS"]))
    proof = fixture.signed(sample["projection_raw"], sample["wheel"], sample["tool_wheels"])
    report = verifier.verify_projected_build(**sample, **proof)
    filename = sample["filename"]
    files = {filename: sample["wheel"], "policy.json": proof["policy_raw"],
             "envelope.json": proof["attestation_raw"], "provenance.json": encode(report),
             "proposal.json": sample["submitted_proposal_raw"]}
    archive = evidence.wheel.read_archive(sample["wheel"])
    manifest, = (parse(v) for n, v in archive.items() if n.endswith("/module.openrgd.json"))
    admission = {k: manifest[k] for k in ("module_id", "module_version", "display_name", "functional_roles")}
    admission.update({v: digest(files[k]) for k, v in evidence.PROOFS.items()})
    admission.update(inspection_sha256=report["inspection_sha256"],
                     manifest_sha256=parse(files["proposal.json"])["manifest_sha256"],
                     artifact=dict(slot_id="wheel", artifact_kind="python_wheel",
                                   platform_profile="py3-none-any", media_type="application/zip",
                                   sha256=digest(sample["wheel"]), filename=filename, size_bytes=len(sample["wheel"])))
    return admission, files


if __name__ == "__main__":
    unittest.main()
