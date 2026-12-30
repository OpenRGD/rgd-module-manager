"""One real Registry ledger, two independent wheel builds and stock Manager processes."""
from datetime import timedelta
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from catalog_contract import AdmissionError
from planning_fixture import fixture_host, fixture_policy, fixture_request
from proposal import digest, encode_proposal as encode, parse
from provenance import verify_provenance
from tuf.api.metadata import Metadata

import projected_build
import projected_fixture as builder
import test_catalog as old
import test_catalog_preview as preview
import test_trusted_review as trust
from test_acquisition import private, write
from test_publication import prepare, signed_view
from test_release_ledger import reserve_request
from tools.projected_reservation import reserve_projected
from tools.projected_review import Selection, Submission, _inspect
from tools.published_catalog import initialize_publications, outbox, publish

from rgd_module_manager import acquisition, catalog, catalog_store, publications
from rgd_module_manager.installation import InstallationEngine
from rgd_module_manager.jobs import JobJournal


def proofs(filename, wheel, proposal, signed, report):
    return {filename: wheel, "proposal.json": proposal, "policy.json": signed["policy_raw"],
            "envelope.json": signed["attestation_raw"], "provenance.json": encode(report)}


def ordinary(*args, **kwargs):
    return publish(**prepare(*args, **kwargs))


def publish_both(x, commit):
    """Reuse Registry #13's writer and Core #92's sample. No ledger access in the consumer."""
    x.reserve()
    tools = builder.archives(os.environ["RGD_TOOL_WHEELS"])
    source, review, writer = (private(x.root / n) for n in ("author", "review", "projected"))
    first, second = builder.sample(source, tools), builder.sample(review, tools)
    raw, wheel, filename = first["projection_raw"], first["wheel"], first["filename"]
    signed = builder.signed(raw, wheel, tools)
    report = projected_build.verify_projected_build(**second, **signed)
    module, version = key = report["module_id"], report["module_version"]
    owner = Selection(second["local_repository"], report["repository_uri"], report["git_commit"],
                      module, version, parse(raw)["recipe"], report["projection_sha256"],
                      second["filename"], second["wheel"])
    submission = Submission(raw, filename, wheel)
    inputs = dict(_inspect(owner, submission)[0], filename=filename)
    extra = {f"projections/{module}/{version}.json": raw,
             f"build-reviews/{module}/{version}.json": encode(report)}
    namespace = module.rsplit(".", 1)[0]
    with patch.multiple(trust, NAMESPACE=namespace, ROLE="publisher-" + namespace):
        bundle = x.catalog.bundle(inputs, version=2, extra_targets=extra)
        req = reserve_request(x.lid, bundle["submitted_proposal_raw"], bundle["review_raw"])
        reserve_projected(owner, submission, request_raw=encode(req), namespace=namespace,
                          cache_dir=writer, bootstrap=x.catalog.bootstrap, ledger=x.ledger,
                          timestamp_sha256=digest(bundle["metadata_files"]["timestamp.json"]),
                          checkpoint_raw=x.ledger.checkpoint(), tool_wheels=tools, **bundle, **signed)

    manifests = {**x.manifests, key: inputs["manifest_raw"]}
    empty = initialize_publications(x.ledger, manifests)
    a = commit(x.ledger, manifests, empty, x.key, x.inputs, x.prov,
               x.writer_cache, x.catalog, version=3)
    one = outbox(x.ledger, manifests, prior=empty)
    with patch.multiple(trust, NAMESPACE=namespace, ROLE="publisher-" + namespace):
        b = commit(x.ledger, manifests, one, key, inputs, signed, writer, x.catalog,
                   projection_raw=raw, extra=extra, version=4)
    both = outbox(x.ledger, manifests, prior=one)
    x.dispose("WITHDRAW", 1)
    withdrawn = outbox(x.ledger, manifests, prior=both)
    x.dispose("REVOKE", 2)
    revoked = outbox(x.ledger, manifests, prior=withdrawn)
    data = {
        x.key: proofs(x.inputs["filename"], x.inputs["artifact_bytes"]["wheel"],
                      x.prov["submitted_proposal_raw"], x.prov, verify_provenance(**x.prov)),
        key: proofs(filename, wheel, first["submitted_proposal_raw"], signed, report),
    }
    print("REGISTRY_PAIR", [x.key, key], "CHECKPOINT", a["approval"]["checkpoint"]["event_sequence"],
          "PROJECTED", digest(wheel), flush=True)
    return (empty, one, both, withdrawn, revoked), (a, b), data


class PublishedCase(unittest.TestCase):
    host = staticmethod(fixture_host)
    commit = staticmethod(ordinary)

    @classmethod
    def setUpClass(cls):
        preview.AdmissionTests.setUpClass()
        cls.addClassCleanup(preview.AdmissionTests.doClassCleanups)
        x = cls.x = preview.AdmissionTests()
        cls.addClassCleanup(x.doCleanups)
        x.setUp()
        cls.views, cls.receipts, cls.materials = publish_both(x, cls.commit)
        cls.keys = list(cls.materials)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.prefix = private(self.root / "prefix")
        self.journal = JobJournal.initialize(InstallationEngine(self.prefix))
        self.journal_bytes = self.journal.path.read_bytes()
        self.state = self.prefix / catalog_store.DIRECTORY / "state.json"
        self.cfg = self.root / "config.json"
        self.request = self.root / "request.json"
        self.lock = self.root / "lock.json"
        self.sock = self.root / "manager.sock"
        self.base = ["--prefix", str(self.prefix), "--socket", str(self.sock)]
        self.kw = dict(prefix=self.prefix, config=self.cfg)
        write(self.request, encode(fixture_request(self.keys)))

    def tearDown(self):
        self.assertEqual(self.journal.path.read_bytes(), self.journal_bytes)
        self.assertFalse((self.prefix / "modules").exists())

    def stage(self, index, version, *, initial=False, payload=None, preview_only=False, **options):
        x = self.x
        raw = self.views[index]
        if preview_only:
            meta = preview.preview_metadata(x.catalog, raw[0], version)
        else:
            view = signed_view(x.catalog, x.inputs, raw, x.reader_cache, version, **options)
            meta = view["fetcher"].files
        catalog_raw, published = payload or raw
        folder = Path(tempfile.mkdtemp(dir=self.root))
        if initial:
            write(folder / "root.json", x.catalog.bootstrap)
        for name in ("timestamp.json", f"{version}.snapshot.json", f"{version}.targets.json"):
            write(folder / name.removeprefix(f"{version}."), meta[name])
        write(folder / "catalog.json", catalog_raw)
        write(folder / "published.json", published)
        config = dict(schema_version=catalog.PAIRED_CONFIG, grants_authority=False,
                      host=self.host(), policy=fixture_policy(self.keys, catalog_id=x.ledger.catalog_id,
                                                               ledger_id=x.lid),
                      root_sha256=digest(x.catalog.bootstrap), catalog_sha256=digest(catalog_raw),
                      published_sha256=digest(published), timestamp_sha256=digest(meta["timestamp.json"]))
        write(self.cfg, encode(config))
        return folder

    def load(self, folder=None, *, first=False, recover=False):
        with catalog.provision(self.prefix, self.cfg, bundle=folder, bootstrap=first, recover=recover) as ctx:
            return ctx["preview_session"].receipt_digests()

    def start(self, index=2):
        folder = self.stage(index, 5, initial=True)
        self.load(folder, first=True)
        shutil.rmtree(folder)

    def plan(self):
        with catalog.provision(self.prefix, self.cfg) as ctx:
            return ctx["preview_session"].plan(host_raw=ctx["host_raw"], policy_raw=ctx["policy_raw"],
                                               request_raw=self.request.read_bytes())

    def inbox(self):
        path = private(self.root / "inbox")
        for files in self.materials.values():
            wheel, = [v for k, v in files.items() if k.endswith(".whl")]
            folder = private(path / digest(wheel)[7:])
            for name, raw in files.items():
                write(folder / name, raw)
        return path

    def cli(self, module, *args, reject=False):
        env = dict(os.environ, PYTHONPATH=os.environ["PAIRED_CONSUMER"])
        command = [sys.executable, "-BO" if sys.flags.optimize else "-B", "-m",
                   "rgd_module_manager." + module, "--prefix", self.prefix, old.CONFIG, self.cfg]
        if module in ("acquisition", "package_closure", "target_review"):
            command.extend(["--request", self.request, "--lock", self.lock])
        p = subprocess.run([*command, *args], env=env, cwd=self.root, capture_output=True, timeout=30)
        if reject:
            self.assertEqual((p.returncode, p.stdout), (2, b""), p.stderr)
            self.assertRegex(p.stderr, rb"^[A-Z_]+\n$")
            return
        self.assertEqual((p.returncode, p.stderr), (0, b""))
        answer = parse(p.stdout)
        self.assertIs(answer["grants_authority"], False)
        self.assertIs(answer["installable"], False)
        self.assertEqual(answer["installation_eligibility"], "HOLD")
        return answer


class Paired(PublishedCase):
    def test_pair_two_publications_same_preview_and_recheck(self):
        self.start(0)
        lock = self.plan()
        self.assertEqual(self.load(), {})
        write(self.lock, lock)
        source = self.inbox()
        self.cli("publications", "--select", *self.keys[0], reject=True)
        self.load(self.stage(1, 6))
        self.assertEqual(len(self.load()), 1)
        self.cli("acquisition", "--source", source, reject=True)
        self.assertFalse((self.prefix / acquisition.DIRECTORY).exists())
        self.load(self.stage(2, 7))
        self.assertEqual(self.plan(), lock)
        self.assertIs(parse(lock)["publication_committed"], False)
        result = self.cli("acquisition", "--source", source)
        shutil.rmtree(source)
        self.assertEqual(self.cli("acquisition", "--recheck"), result)
        self.assertEqual(result["schema_version"], acquisition.PAIRED_FORMAT)
        self.assertEqual(result["acquisition"], "VERIFIED")
        self.assertIs(result["publication_committed"], True)
        self.assertIs(result["installation_performed"], False)
        self.assertIn("PREVIEW_LOCK_ONLY", result["reasons"])
        self.assertNotIn("PUBLICATION_NOT_COMMITTED", result["reasons"])
        self.assertEqual(result["published_sha256"], digest(self.views[2][1]))
        self.assertEqual(result["timestamp_sha256"], parse(self.cfg.read_bytes())["timestamp_sha256"])
        receipts = {r["publication_receipt_sha256"] for r in result["releases"]}
        self.assertEqual(receipts, {digest(encode(r)) for r in self.receipts})
        print("PUBLISHED_WHEELS", len(receipts), result["acquisition"], result["installation_eligibility"],
              flush=True)

    def test_pair_terminal_dispositions_keep_both_receipts(self):
        self.start()
        self.cli("publications", "--select", *self.keys[0])
        self.cli("publications", "--select", self.keys[0][0], "1.2.3", reject=True)
        write(self.lock, self.plan())
        acquisition.acquire(**self.kw, request=self.request, lock=self.lock, source=self.inbox())
        for i, state in ((3, "WITHDRAWN"), (4, "REVOKED")):
            self.load(self.stage(i, i + 3))
            report = publications.inspect(**self.kw)
            by_id = {r["module_id"]: r for r in report["entries"]}
            dead, live = (by_id[k[0]] for k in self.keys)
            self.assertEqual(dead["catalog_state"], state)
            self.assertIs(dead["selectable_as_published"], False)
            self.assertEqual(dead["publication_receipt_sha256"], digest(encode(self.receipts[0])))
            self.assertIs(live["selectable_as_published"], True)
            self.assertEqual(publications.inspect(**self.kw, select=self.keys[1])["entries"], [live])
            with self.assertRaisesRegex(AdmissionError, "RELEASE_NOT_SELECTABLE"):
                publications.inspect(**self.kw, select=self.keys[0])
            self.cli("acquisition", "--recheck", reject=True)
        with self.assertRaisesRegex(AdmissionError, "CATALOG_CHECKPOINT_ROLLBACK"):
            self.load(self.stage(2, 8))
        self.load(self.stage(4, 9), recover=True)
        self.cli("publications", "--select", *self.keys[0], reject=True)

    def test_pair_loss_at_unchanged_checkpoint_preserves_trust_floors(self):
        self.start()
        accepted = self.cfg.read_bytes()
        with self.assertRaisesRegex(AdmissionError, "PUBLICATION_PREFIX_CHANGED"):
            self.load(self.stage(1, 10))
        _, scope, _, _ = catalog._configuration(self.cfg, self.prefix)
        phase, _, saved = catalog_store.load(self.state.parent, scope)
        self.assertEqual(phase, "blocked")
        self.assertEqual((saved["catalog"], saved["published"]), self.views[2])
        for name in ("timestamp", "snapshot", "targets"):
            self.assertEqual(Metadata.from_bytes(saved[name]).signed.version, 10)
        write(self.cfg, accepted)
        self.cli("publications", reject=True)
        with self.assertRaises(AdmissionError):
            self.load(self.stage(2, 9), recover=True)
        with self.assertRaises(catalog_store.CatalogError):
            self.load(self.stage(2, 11))
        with self.assertRaisesRegex(AdmissionError, "PUBLICATION_PREFIX_CHANGED"):
            self.load(self.stage(0, 12), recover=True)
        self.load(self.stage(2, 13), recover=True)
        self.assertEqual(len(self.load()), 2)

    def test_pair_both_direct_targets_required_on_one_refresh(self):
        for options in (dict(payload=self.views[1]), dict(preview_only=True),
                        dict(expired=True), dict(bad_registry_signature=True)):
            with self.subTest(options=list(options)), self.assertRaises(AdmissionError):
                self.load(self.stage(2, 5, initial=True, **options), first=True)
            self.assertFalse(self.state.exists())
        original = catalog.OfflineMetadata._fetch
        traffic = []

        def observe(fetcher, url):
            traffic.append(url)
            return original(fetcher, url)

        with patch.object(catalog.OfflineMetadata, "_fetch", observe):
            self.start()
        self.assertEqual(traffic.count(catalog.BASE + "timestamp.json"), 1)
        self.assertEqual(traffic.count(catalog.BASE + "5.targets.json"), 1)
        with self.assertRaisesRegex(AdmissionError, "PUBLICATION_TARGET_REJECTED"):
            self.load(self.stage(3, 6, payload=(self.views[3][0], self.views[2][1])))
        with self.assertRaises(catalog_store.CatalogError):
            self.load()
        self.load(self.stage(3, 7), recover=True)

    def test_pair_profile_and_pins_are_closed(self):
        first = self.stage(2, 5, initial=True)
        published = first / "published.json"
        raw = published.read_bytes()
        published.unlink()
        with self.assertRaises(catalog_store.CatalogError):
            self.load(first, first=True)
        write(published, raw + b" " * 65536)
        with self.assertRaises(catalog_store.CatalogError):
            self.load(first, first=True)
        write(published, raw)
        self.load(first, first=True)
        before = self.state.read_bytes()
        cfg = parse(self.cfg.read_bytes())
        legacy = dict(cfg, schema_version=catalog.CONFIG)
        del legacy["published_sha256"]
        for change in (legacy, dict(cfg, published_sha256=digest(b"x")),
                       dict(cfg, schema_version=catalog.CONFIG), dict(cfg, grants_authority=True)):
            write(self.cfg, encode(change))
            with self.assertRaises(catalog_store.CatalogError):
                self.load()
        with self.assertRaises(catalog_store.CatalogError):
            self.load(first, first=True)
        self.assertEqual(self.state.read_bytes(), before)
        write(self.cfg, encode(cfg))
        self.assertEqual(len(self.load()), 2)

    def test_pair_explicit_adoption_of_exact_ready_preview_only(self):
        first = self.stage(2, 5, initial=True)
        paired = self.cfg.read_bytes()
        legacy = dict(parse(paired), schema_version=catalog.CONFIG)
        del legacy["published_sha256"]
        write(self.cfg, encode(legacy))
        (first / "published.json").unlink()
        with catalog.provision(self.prefix, self.cfg, bundle=first, bootstrap=True):
            pass
        before = self.state.read_bytes()
        lock = self.plan()
        with self.assertRaises(catalog_store.CatalogError):
            publications.inspect(**self.kw)
        later = self.stage(2, 6)
        with self.assertRaises(catalog_store.CatalogError):
            with catalog.provision(self.prefix, self.cfg, bundle=later, adopt_pair=True):
                self.fail("adoption advanced metadata")
        (first / "root.json").unlink()
        target = first / "published.json"
        write(target, self.views[1][1])
        write(self.cfg, encode(dict(parse(paired), published_sha256=digest(target.read_bytes()))))
        with self.assertRaisesRegex(AdmissionError, "PUBLICATION_TARGET_REJECTED"):
            with catalog.provision(self.prefix, self.cfg, bundle=first, adopt_pair=True):
                self.fail("wrong target")
        write(target, self.views[2][1])
        write(self.cfg, paired)
        with self.assertRaises(catalog_store.CatalogError):
            self.load(first)
        args = [old.CONFIG, str(self.cfg), old.BUNDLE, str(first), "--catalog-adopt-pair"]
        old.Local.crash(self, args, "before")
        self.assertEqual(self.state.read_bytes(), before)
        old.Local.crash(self, args, "after")
        shutil.rmtree(first)
        self.assertEqual(self.plan(), lock)
        self.assertEqual(len(self.load()), 2)
        with self.assertRaises(catalog_store.CatalogError):
            with catalog.provision(self.prefix, self.cfg, bundle=later, adopt_pair=True):
                self.fail("second adoption")
        write(self.cfg, encode(legacy))
        with self.assertRaises(catalog_store.CatalogError):
            self.load()

    def test_pair_corrupt_or_lost_store_does_not_reenroll(self):
        self.start()
        original = self.state.read_bytes()
        write(self.state, original[:-7])
        self.cli("publications", reject=True)
        write(self.state, original)
        config, scope, _, _ = catalog._configuration(self.cfg, self.prefix)
        _, _, files = catalog_store.load(self.state.parent, scope)
        files["published"] = self.views[1][1]
        # Even a recomputed storage checksum and changed owner pin cannot
        # substitute a different target under the retained signed metadata.
        catalog_store.publish(self.state.parent, scope, files, "ready")
        write(self.cfg, encode(dict(config, published_sha256=digest(files["published"]))))
        with self.assertRaisesRegex(AdmissionError, "PUBLICATION_TARGET_REJECTED"):
            self.load()
        self.state.unlink()
        with self.assertRaises(catalog_store.CatalogError):
            self.load(self.stage(2, 6, initial=True), first=True)

    def test_pair_crash_before_commit_exact_replay_after_commit_lost_ack(self):
        self.start(1)
        previous = self.cfg.read_bytes()
        folder = self.stage(2, 6)
        next_config = self.cfg.read_bytes()
        args = [old.CONFIG, str(self.cfg), old.BUNDLE, str(folder)]
        old.Local.crash(self, args, "before")
        write(self.cfg, previous)
        with self.assertRaises(catalog_store.CatalogError):
            self.load()
        with self.assertRaises(catalog_store.CatalogError):
            self.load(self.stage(3, 7), recover=True)
        write(self.cfg, next_config)
        with self.assertRaises(catalog_store.CatalogError):
            self.load(folder)
        self.assertEqual(len(self.load(folder, recover=True)), 2)
        args[-1] = str(self.stage(3, 7))
        old.Local.crash(self, args, "after")
        shutil.rmtree(args[-1])
        current = self.cfg.read_bytes()
        write(self.cfg, next_config)
        with self.assertRaises(catalog_store.CatalogError):
            self.load()
        write(self.cfg, current)
        self.assertEqual(len(self.load()), 2)
        with self.assertRaisesRegex(AdmissionError, "RELEASE_NOT_SELECTABLE"):
            publications.inspect(**self.kw, select=self.keys[0])

    def test_pair_exclusive_owner_expiry_clock_and_release(self):
        self.start()
        with catalog.provision(self.prefix, self.cfg) as context:
            session = context["preview_session"]
            with self.assertRaises(BlockingIOError):
                publications.inspect(**self.kw)
            _, copy = session.select_published(*self.keys[0])
            copy["installable"] = True
            self.assertIs(session.select_published(*self.keys[0])[1]["installable"], False)
        with self.assertRaises(catalog_store.CatalogError):
            session.select_published(*self.keys[0])
        for stop in (self.x.catalog.expiry, catalog._now() - timedelta(seconds=2)):
            with catalog.provision(self.prefix, self.cfg) as context:
                session = context["preview_session"]
                with patch.object(catalog, "_now", return_value=stop):
                    with self.assertRaises(catalog_store.CatalogError):
                        session.select_published(*self.keys[0])
                with self.assertRaises(catalog_store.CatalogError):
                    session.select_published(*self.keys[1])

    def test_socket_original_abi_across_paired_restarts(self):
        # Use the stock service and independent client from the v0.1 acceptance.
        peer = old.Socket()
        peer.prefix, peer.sock = self.prefix, self.sock
        peer.env = dict(os.environ, PYTHONPATH=os.environ["PAIRED_SERVICE"])
        first = self.stage(1, 5, initial=True)
        sha = digest(self.views[1][0])
        with peer.serving([old.CONFIG, str(self.cfg), old.BUNDLE, str(first), old.BOOT]):
            baseline = peer.client("plan-preview", sha, str(self.request))["result"]
        shutil.rmtree(first)
        update = self.stage(2, 6)
        with peer.serving([old.CONFIG, str(self.cfg), old.BUNDLE, str(update)]):
            current = peer.client("plan-preview", sha, str(self.request))["result"]
            self.assertEqual(current, baseline)
            self.assertIs(current["lock"]["publication_committed"], False)
            self.assertIs(current["lock"]["installable"], False)
        shutil.rmtree(update)
        with peer.serving([old.CONFIG, str(self.cfg)]):
            self.assertEqual(peer.client("describe")["result"]["preview_snapshot_sha256"], sha)
            self.assertEqual(peer.client("jobs")["result"]["jobs"], [])
        self.assertEqual(len(self.cli("publications")["entries"]), 2)


if __name__ == "__main__":
    unittest.main()
