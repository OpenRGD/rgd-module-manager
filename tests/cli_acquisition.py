"""D.4F acceptance. Only the test producer sees Git, the Registry and disposable keys."""
from dataclasses import replace
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

import cli_approval as registry
from planning_fixture import fixture_host, fixture_policy
from proposal import digest, encode_proposal as encode, parse
from rgd_module_manager import acquisition, cli_eligibility as cli, installation
from rgd_module_manager.artifact_evidence import Rejected
from test_published import PublishedCase, private, write

PYTHON = Path(os.environ["PY310"]).resolve(strict=True)
PIN = digest(PYTHON.read_bytes())
KEY = registry.KEY


class CliCase(PublishedCase):
    profile_choice = None

    @classmethod
    def setUpClass(cls):
        # Reuse the exact D.4E writer and its D.4D source, proof and signing fixtures.
        registry.CliApproval.setUpClass()
        cls.addClassCleanup(registry.CliApproval.doClassCleanups)
        x = cls.x = registry.CliApproval()
        cls.addClassCleanup(x.doCleanups)
        x.setUp()
        if cls.profile_choice is not None:
            x.attach_profile(*cls.profile_choice)
        cls.keys = [KEY]
        cls.receipt = registry.publish(**x.publication(3))
        cls.views = [x.prior, registry.outbox(x.ledger, x.manifests, prior=x.prior)]
        for rev, op in ((1, "WITHDRAW"), (2, "REVOKE")):
            x.change(op, rev)
            cls.views.append(registry.outbox(x.ledger, x.manifests, prior=cls.views[-1]))
        ev = x.evidence
        target = x.candidate.target
        cls.filename = ev.inputs["filename"]
        cls.sha = digest(ev.inputs["wheel"])
        cls.native, = [dep["native"]["sha256"] for dep in parse(target.evidence)["dependencies"] if dep["native"]]
        cls.owner = digest(ev.owner_policy_raw)
        cls.materials = {KEY: {
            cls.filename: ev.inputs["wheel"], "policy.json": x.reservation["policy_raw"],
            "envelope.json": x.reservation["attestation_raw"], "provenance.json": x.standard[1]["build_raw"],
            "proposal.json": x.reservation["submitted_proposal_raw"], "manifest.json": ev.manifest_raw,
            "extension.json": next(iter(ev.descriptor_bytes.values())), "mapping.json": ev.binding_raw,
            "materials.json": x.materials, "builder-review.json": encode(x.standard[1]["signed"])}}
        cls.runtime = {**target.wheels, "release-policy.json": x.policy, "runtime.lock": target.lock,
                       "evidence.json": target.evidence}
        cls.origin = {**{k + ".json": raw for k, raw in ev.proofs.items()},
                      "owner-policy.json": ev.owner_policy_raw, "producer.lock": x.candidate.producer_lock}

    def refresh(self, index, *, initial=False):
        x = self.x
        raw = self.views[index]
        version = 2 if not index else 3 + index
        top = {registry.PREVIEW: raw[0], registry.TARGET: raw[1]}
        if not index:
            top[x.registry] = None
        meta = x.metadata(version, top=top, delegated={x.producer: None} if not index else {})
        config = dict(schema_version=acquisition.catalog.PAIRED_CONFIG, grants_authority=False, host=self.host,
                      policy=fixture_policy(self.keys, catalog_id=x.ledger.catalog_id, ledger_id=x.ledger.ledger_id),
                      root_sha256=digest(x.catalog.bootstrap), catalog_sha256=digest(raw[0]),
                      published_sha256=digest(raw[1]), timestamp_sha256=digest(meta["timestamp.json"]))
        write(self.cfg, encode(config))
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            folder = Path(tmp)
            if initial:
                write(folder / "root.json", x.catalog.bootstrap)
            for name in ("timestamp.json", f"{version}.snapshot.json", f"{version}.targets.json"):
                write(folder / name.removeprefix(f"{version}."), meta[name])
            write(folder / "catalog.json", raw[0])
            write(folder / "published.json", raw[1])
            self.load(folder, first=initial)

    def setUp(self):
        super().setUp()
        self.host = fixture_host(architecture="x86_64", python_version="3.10.22")
        self.refresh(0, initial=True)
        write(self.lock, self.plan())
        self.kw.update(request=self.request, lock=self.lock)
        self.selection = cli.Selection(PYTHON, PIN, self.host["host_id"], [(self.sha, self.owner)], [self.native])
        self.source = self.inbox()
        self.folder = self.source / self.sha[7:]
        self.dest = self.prefix / acquisition.DIRECTORY / digest(self.lock.read_bytes())[7:]
        runtime = private(self.folder / "runtime")
        origin = private(runtime / "origin")
        for path, group in ((runtime, self.runtime), (origin, self.origin)):
            for name, raw in group.items():
                write(path / name, raw)

    def tearDown(self):
        super().tearDown()
        self.assertFalse(list(self.prefix.glob(".cli-probe-*")))
        self.assertNotIn("rgd_cognition", sys.modules)

    def options(self):
        return ["--isolated-cli", PYTHON, "--host-id", self.host["host_id"], "--interpreter-sha256", PIN,
                "--cli-policy", self.sha, self.owner, "--review-extension-sha256", self.native]

    def acquire(self, **overrides):
        return acquisition.acquire(**self.kw, source=self.source, cli=replace(self.selection, **overrides))


class CliAcquisition(CliCase):
    def test_exact_release_and_independent_recheck(self):
        self.cli("acquisition", *self.options(), "--source", self.source, reject=True)
        self.assertFalse(self.dest.exists())
        self.refresh(1)
        self.assertEqual(self.plan(), self.lock.read_bytes())
        before = self.state.read_bytes()
        outcome = self.acquire()
        shutil.rmtree(self.source)
        self.assertEqual(self.cli("acquisition", *self.options(), "--recheck"), outcome)
        self.assertEqual(self.state.read_bytes(), before)
        self.assertEqual(outcome["schema_version"], cli.FORMAT)
        self.assertEqual(outcome["target"]["python"], "3.10.22")
        self.assertEqual(outcome["interpreter_sha256"], PIN)
        self.assertTrue(outcome["isolated_plan_eligible"] and outcome["empty_environment_verified"])
        self.assertTrue(outcome["dependency_publishers_verified"] and outcome["publication_committed"])
        self.assertEqual(outcome["verified_publishers"], 6)
        self.assertFalse(outcome["native_execution_verified"] or outcome["installation_performed"]
                         or outcome["dependency_build_provenance_verified"] or outcome["runtime_evaluated"])
        self.assertEqual(outcome["activation"], "HOLD")
        row, = outcome["releases"]
        self.assertEqual(row["extension_sha256"], [self.native])
        self.assertEqual(row["publication_receipt_sha256"], digest(encode(self.receipt)))
        self.assertEqual(row["entry_point"]["target"], "rgd_cognition.__main__:main")
        self.assertEqual(row["entry_point"]["execution"]["activation_mode"], "on_demand")
        self.assertEqual(row["artifact_sha256"], self.sha)
        self.assertEqual(row["producer_lock_sha256"], digest(self.origin["producer.lock"]))
        self.assertTrue(row["builder_signature_verified"] and row["registry_inspection_matched"])
        self.assertFalse(row["build_replayed"])
        self.assertEqual(len(list(self.dest.rglob("*.whl"))), 7)
        with self.assertRaises(installation.InstallError):
            installation.request_from_bytes(encode(outcome))
        print("CLI_ACQUIRED", self.sha, "CPython", outcome["target"]["python"], "publishers", 6,
              "native", self.native, "isolated plan eligible, installation HOLD", flush=True)

    def test_published_only_and_no_downgrade(self):
        with patch.object(cli, "_probe", side_effect=AssertionError("unpublished probe")):
            with self.assertRaises(ValueError):
                self.acquire()
        self.refresh(1)
        self.cli("acquisition", "--source", self.source, reject=True)
        self.cli("acquisition", "--source", self.source, "--cli-policy", self.sha, self.owner, reject=True)
        self.cli("acquisition", *self.options(), "--source", self.source, "--cli-policy", self.sha, self.owner,
                 reject=True)
        self.assertFalse(self.dest.exists())

    def test_provenance_and_runtime_substitution(self):
        self.refresh(1)
        native, = (self.folder / "runtime").glob("rpds_py*.whl")
        paths = [self.folder / name for name in (self.filename, "manifest.json", "extension.json",
                 "mapping.json", "materials.json", "builder-review.json", "envelope.json",
                 "provenance.json", "policy.json", "proposal.json", "runtime/release-policy.json",
                 "runtime/evidence.json", "runtime/runtime.lock", "runtime/origin/producer.lock",
                 "runtime/origin/owner-policy.json", "runtime/origin/" + native.name + ".json")]
        for path in [*paths, native]:
            original = path.read_bytes()
            write(path, original + b" ")
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                self.acquire()
            self.assertFalse(self.dest.exists())
            write(path, original)

        proof = self.folder / "runtime" / "origin" / (native.name + ".json")
        write(proof, next(data for k, data in self.origin.items()
                          if k.endswith(".whl.json") and k != proof.name))
        with self.assertRaisesRegex(ValueError, "ORIGIN_ATTESTATION"):
            self.acquire()
        self.assertFalse(self.dest.exists())

    def test_host_interpreter_and_exact_owner_selection(self):
        self.refresh(1)
        other = Path(sys.executable).resolve()
        alias = self.root / "python"
        alias.symlink_to(PYTHON)
        # A valid reviewer interpreter is still the wrong target.
        for change in (dict(interpreter=other, interpreter_sha256=digest(other.read_bytes())),
                       dict(interpreter=alias), dict(interpreter_sha256=self.owner), dict(host_id="other"),
                       dict(policies=[(self.sha, PIN)]), dict(policies=[]), dict(extensions=[]),
                       dict(extensions=[self.native, self.native]), dict(extensions=[self.native, PIN])):
            with self.subTest(change=change.keys()), self.assertRaises(Rejected):
                self.acquire(**change)
        with patch.object(cli.subprocess, "run", side_effect=AssertionError("untrusted interpreter")):
            with self.assertRaisesRegex(Rejected, "TARGET_INTERPRETER"):
                self.acquire(interpreter_sha256=self.owner)
        self.assertFalse(self.dest.exists())

    def test_exact_custody_and_no_cached_fallback(self):
        self.refresh(1)
        self.cli("acquisition", *self.options(), "--source", self.source)
        original = self.folder / "runtime" / "origin" / "producer.lock"
        extra = self.folder / "runtime" / "injected.pth"
        write(extra, b"unexpected")
        self.cli("acquisition", *self.options(), "--source", self.source, reject=True)
        extra.unlink()
        moved = self.root / "other.lock"
        original.rename(moved)
        original.symlink_to(moved)
        self.cli("acquisition", *self.options(), "--source", self.source, reject=True)
        original.unlink()
        original.hardlink_to(moved)
        self.cli("acquisition", *self.options(), "--source", self.source, reject=True)
        moved.unlink()
        retained = self.dest / self.sha[7:] / "runtime" / "origin" / "producer.lock"
        write(retained, b"changed")
        self.cli("acquisition", *self.options(), "--recheck", reject=True)
        self.cli("acquisition", *self.options(), "--source", self.source, reject=True)
        self.assertEqual(retained.read_bytes(), b"changed")

    def test_withdrawal_and_revocation_win_over_retained_bytes(self):
        self.refresh(1)
        self.acquire()
        for index in (2, 3):
            self.refresh(index)
            self.cli("acquisition", *self.options(), "--recheck", reject=True)
            self.cli("acquisition", *self.options(), "--source", self.source, reject=True)
            self.assertEqual(self.load(), {KEY: digest(encode(self.receipt))})
            self.assertTrue(self.dest.exists())

    def test_atomic_failure_and_lost_ack(self):
        self.refresh(1)
        publish = installation.publish_noreplace
        with patch.object(acquisition, "_fresh", side_effect=[None, None, Rejected("CATALOG_EXPIRED")]):
            with self.assertRaisesRegex(Rejected, "CATALOG_EXPIRED"):
                self.acquire()
        self.assertFalse(self.dest.exists())

        def lose_ack(stage, dest):
            publish(stage, dest)
            raise OSError("lost acknowledgement")

        with patch.object(installation, "publish_noreplace", side_effect=lose_ack):
            with self.assertRaises(installation.InstallError):
                self.acquire()
        self.assertTrue(self.dest.is_dir())
        self.assertFalse(list(self.dest.parent.glob(".pending-*")))
        checked = self.cli("acquisition", *self.options(), "--recheck")
        self.assertEqual(checked, self.acquire())

    def test_existing_installation_blocks_a_fresh_plan(self):
        self.refresh(1)
        final = private(private(private(self.prefix / "modules") / KEY[0]) / KEY[1])
        try:
            self.cli("acquisition", *self.options(), "--source", self.source, reject=True)
            self.assertFalse(self.dest.exists())
            self.assertEqual(list(final.iterdir()), [])
        finally:
            shutil.rmtree(self.prefix / "modules")


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
