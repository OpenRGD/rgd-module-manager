"""Actual TUF over synthetic multi-module records, plus actual provenance path.

Multi-module graph fixtures are signed test records, not published builds.
The final test uses the existing real source/build/ledger fixture.
"""
from copy import deepcopy
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from proposal import parse,digest,encode_proposal
from planning_contract import PlanningError,validate_lock,validate_discovery,key
from planning_fixture import (CAT,LID,A,B,C,E,D,fixture_catalog,fixture_host,
                              fixture_policy,fixture_request,fixture_lock)
from catalog_contract import AdmissionError
from rgd_module_manager.planning import open_planning_session
from rgd_module_manager.discovery import discover_preview
from test_trusted_review import CatalogFixture
from test_catalog_preview import AdmissionTests,preview_metadata
from tools.review_trusted_candidate import MemoryMetadata,BASE

Z=("org.example.zzz","1.0.0")
DIAMOND={A:[C,B],B:[E],C:[E],E:[]}

class GraphTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.cache=Path(self.temp.name)
        self.signer=CatalogFixture()
    def open(self,catalog,version=1,prior=None,**kw):
        raw=encode_proposal(catalog) if isinstance(catalog,dict) else catalog
        metadata=preview_metadata(self.signer,raw,version,**kw)
        return open_planning_session(catalog_raw=raw,catalog_id=CAT,ledger_id=LID,
            cache_dir=self.cache,metadata_base_url=BASE,fetcher=MemoryMetadata(metadata),
            bootstrap=self.signer.bootstrap if prior is None else None,prior_raw=prior)
    def inputs(self,graph,roots=(A,),host=None,policy=None,request=None):
        return {"host_raw":encode_proposal(fixture_host() if host is None else host),
                "policy_raw":encode_proposal(fixture_policy(sorted(graph)) if policy is None else policy),
                "request_raw":encode_proposal(fixture_request(roots) if request is None else request)}
    def plan(self,graph,roots=(A,),states=None,**kw):
        session=self.open(fixture_catalog(graph,states))
        args=self.inputs(graph,roots,**kw)
        return session,session.plan(**args),args
    def test_diamond_shared_dependency_and_independent_expected_lock(self):
        session,raw,args=self.plan(DIAMOND)
        lock=validate_lock(raw)
        self.assertEqual([key(x) for x in lock["releases"]],[E,B,C,A])
        expected=fixture_lock(DIAMOND,[A],[E,B,C,A])
        expected.update(host_context_sha256=digest(args["host_raw"]),
                        planning_policy_sha256=digest(args["policy_raw"]),
                        plan_request_sha256=digest(args["request_raw"]))
        self.assertEqual(lock,expected)
        self.assertEqual(raw,session.plan(**args))
        self.assertEqual(session.verify_lock(raw,**args)["lock_sha256"],digest(raw))
        for k in ("installable","grants_authority","publication_committed",
                  "host_compatibility_verified","package_dependencies_resolved","runtime_evaluated"):
            self.assertIs(lock[k],False)
        self.assertTrue(lock["module_dependency_graph_resolved"])
        self.assertTrue(all(not x["artifact_bytes_verified"] for x in lock["releases"]))
    def test_multiple_roots_sorted_and_unrelated_entry_excluded(self):
        graph={**DIAMOND,Z:[]}
        session,raw,args=self.plan(graph,(C,A))
        lock=validate_lock(raw)
        self.assertEqual([key(x) for x in lock["roots"]],[A,C])
        self.assertEqual([key(x) for x in lock["releases"]],[E,B,C,A])
    def test_missing_exact_version_never_falls_back(self):
        graph={A:[B],(B[0],"2.0.0"):[]}
        session=self.open(fixture_catalog(graph))
        p=fixture_policy([A,B,(B[0],"2.0.0")])
        with self.assertRaisesRegex(PlanningError,"DEPENDENCY_RELEASE_MISSING"):
            session.plan(**self.inputs(graph,policy=p))
    def test_cycle_is_rejected(self):
        graph={A:[B],B:[C],C:[A]}
        with self.assertRaisesRegex(PlanningError,"DEPENDENCY_CYCLE"):self.plan(graph)
    def test_conflicting_transitive_versions(self):
        e2=(E[0],"2.0.0")
        graph={A:[B,C],B:[E],C:[e2],E:[],e2:[]}
        with self.assertRaisesRegex(PlanningError,"MODULE_VERSION_CONFLICT"):self.plan(graph)
    def test_conflicting_root_versions(self):
        a2=(A[0],"2.0.0");graph={A:[],a2:[]}
        with self.assertRaisesRegex(PlanningError,"MODULE_VERSION_CONFLICT"):self.plan(graph,(A,a2))
    def test_exact_allowlist_covers_transitive_dependencies(self):
        p=fixture_policy([A,B,C])
        with self.assertRaisesRegex(PlanningError,"RELEASE_POLICY_DENIED"):self.plan(DIAMOND,policy=p)
    def test_preview_denied_by_policy(self):
        p=fixture_policy(DIAMOND,allow_preview_planning=False)
        with self.assertRaisesRegex(PlanningError,"PREVIEW_PLANNING_DENIED"):self.plan(DIAMOND,policy=p)
    def test_plan_budget_counts_transitive_closure(self):
        p=fixture_policy(DIAMOND,max_modules=3)
        with self.assertRaisesRegex(PlanningError,"PLAN_MODULE_LIMIT"):self.plan(DIAMOND,policy=p)
    def test_wrong_host_and_catalog_policy_scope(self):
        s=self.open(fixture_catalog(DIAMOND))
        for p,code in ((fixture_policy(DIAMOND,host_id="org.other.host"),"HOST_POLICY_SCOPE_MISMATCH"),
                       (fixture_policy(DIAMOND,catalog_id="org.other.catalog"),"CATALOG_POLICY_SCOPE_MISMATCH"),
                       (fixture_policy(DIAMOND,ledger_id="00000000-0000-4000-8000-000000000099"),"CATALOG_POLICY_SCOPE_MISMATCH")):
            with self.subTest(code=code),self.assertRaisesRegex(PlanningError,code):
                s.plan(**self.inputs(DIAMOND,policy=p))
    def test_host_profile_is_declared_tag_check_only(self):
        s=self.open(fixture_catalog({A:[]}))
        for host in (fixture_host(python_version=None),fixture_host(python_version="2.7.0"),
                     fixture_host(supported_wheel_tags=[])):
            with self.subTest(host=host),self.assertRaisesRegex(PlanningError,"DECLARED_HOST_PROFILE_MISMATCH"):
                s.plan(**self.inputs({A:[]},host=host))
        for host in (fixture_host(os="linux",architecture="aarch64"),fixture_host(os="windows",architecture="x86_64")):
            lock=parse(s.plan(**self.inputs({A:[]},host=host)))
            self.assertFalse(lock["host_compatibility_verified"])
    def test_floating_invalid_or_duplicate_root_requests(self):
        s=self.open(fixture_catalog({A:[]}))
        for roots in ([(A[0],"latest")],[(A[0],"^1.0.0")],[A,A]):
            with self.subTest(roots=roots),self.assertRaises(PlanningError):
                s.plan(**self.inputs({A:[]},roots))
    def test_initial_withdrawn_dependency_is_visible_but_not_selectable(self):
        s=self.open(fixture_catalog(DIAMOND,{E:"WITHDRAWN"}))
        entry=s.status(*E)
        self.assertEqual(entry["catalog_state"],"WITHDRAWN")
        self.assertEqual(entry["local_status"]["installation"],"unknown")
        with self.assertRaisesRegex(PlanningError,"RELEASE_WITHDRAWN"):s.plan(**self.inputs(DIAMOND))
    def test_revoked_dependency(self):
        with self.assertRaisesRegex(PlanningError,"RELEASE_REVOKED"):self.plan(DIAMOND,states={E:"REVOKED"})
    def test_lock_tamper_or_exact_input_change(self):
        s,raw,args=self.plan(DIAMOND)
        modified=parse(raw);modified["releases"][0]["artifact"]["sha256"]="sha256:"+"b"*64
        for bad in (encode_proposal(modified),raw+b" "):
            with self.subTest(bad=bad),self.assertRaisesRegex(PlanningError,"DEPLOYMENT_LOCK_INPUT_MISMATCH"):
                s.verify_lock(bad,**args)
        for k in args:
            changed={**args,k:args[k]+b" "}
            with self.subTest(k=k),self.assertRaisesRegex(PlanningError,"DEPLOYMENT_LOCK_INPUT_MISMATCH"):
                s.verify_lock(raw,**changed)
    def test_new_authenticated_snapshot_invalidates_old_lock_even_unrelated_change(self):
        s,raw,args=self.plan(DIAMOND)
        graph={**DIAMOND,Z:[]}
        fresh=self.open(fixture_catalog(graph),2,prior=s.retained_bytes)
        with self.assertRaisesRegex(PlanningError,"DEPLOYMENT_LOCK_INPUT_MISMATCH"):fresh.verify_lock(raw,**args)
        self.assertNotEqual(fresh.plan(**args),raw)
    def test_new_authenticated_revocation_blocks_previous_lock(self):
        s,raw,args=self.plan(DIAMOND)
        updated=fixture_catalog(DIAMOND)
        cp=updated["checkpoint"];cp["event_sequence"]+=1;cp["event_sha256"]="sha256:"+"b"*64
        e=next(x for x in updated["entries"] if key(x["admission"])==E)
        e.update(state="REVOKED",release_revision=2,state_event_sequence=cp["event_sequence"],
                 state_receipt_sha256=cp["event_sha256"])
        fresh=self.open(updated,2,prior=s.retained_bytes)
        self.assertEqual(fresh.status(*E)["catalog_state"],"REVOKED")
        with self.assertRaisesRegex(PlanningError,"RELEASE_REVOKED"):fresh.verify_lock(raw,**args)
        with self.assertRaises(AdmissionError):self.open(s.retained_bytes,1,prior=fresh.retained_bytes)
    def test_bad_signature_cannot_open_session(self):
        with self.assertRaises(AdmissionError):self.open(fixture_catalog({A:[]}),bad_signer=True)
    def test_discovery_projection_preserves_scope_and_unknowns(self):
        s=self.open(fixture_catalog(DIAMOND))
        d=s.discover();validate_discovery(encode_proposal(d))
        self.assertEqual(d["source_sha256"],digest(s.retained_bytes))
        self.assertEqual(len(d["entries"]),4)
        for e in d["entries"]:
            self.assertTrue(all(e["local_status"][k]=="unknown" for k in
                ("compatibility","installation","integrity","activation","execution","health")))
            self.assertFalse(e["installable"])
        with self.assertRaisesRegex(PlanningError,"DISCOVERY_RELEASE_NOT_FOUND"):s.status(*Z)
        d["entries"].clear()
        self.assertEqual(len(s.discover()["entries"]),4)
    def test_no_network_or_process_during_planning(self):
        s=self.open(fixture_catalog(DIAMOND))
        before={p.relative_to(self.cache):p.read_bytes() for p in self.cache.rglob("*") if p.is_file()}
        with patch.object(socket,"socket",side_effect=AssertionError("network")),\
             patch.object(subprocess,"Popen",side_effect=AssertionError("process")):
            s.discover()
            s.plan(**self.inputs(DIAMOND))
        after={p.relative_to(self.cache):p.read_bytes() for p in self.cache.rglob("*") if p.is_file()}
        self.assertEqual(before,after)

class ActualFlow(AdmissionTests):
    def test_real_built_wheel_to_lock_and_exact_recheck(self):
        self.reserve()
        raw=self.view()
        def refresh(version,prior=None):
            return open_planning_session(catalog_raw=raw,catalog_id=self.request["catalog_id"],ledger_id=self.lid,
                cache_dir=self.reader_cache,metadata_base_url=BASE,
                fetcher=MemoryMetadata(preview_metadata(self.catalog,raw,version)),
                bootstrap=self.catalog.bootstrap if prior is None else None,prior_raw=prior)
        session=refresh(2)
        args={"host_raw":encode_proposal(fixture_host()),
              "policy_raw":encode_proposal(fixture_policy([self.key],catalog_id=self.request["catalog_id"],ledger_id=self.lid)),
              "request_raw":encode_proposal(fixture_request([self.key]))}
        lock_raw=session.plan(**args);lock=parse(lock_raw)
        self.assertEqual(len(lock["releases"]),1)
        self.assertEqual(lock["releases"][0]["artifact"]["sha256"],digest(self.inputs["artifact_bytes"]["wheel"]))
        self.assertFalse(lock["releases"][0]["artifact_bytes_verified"])
        fresh=refresh(3,session.retained_bytes)
        self.assertTrue(fresh.verify_lock(lock_raw,**args)["exact_recomputation_match"])

if __name__=="__main__":
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(GraphTests)
    suite.addTest(ActualFlow("test_real_built_wheel_to_lock_and_exact_recheck"))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
