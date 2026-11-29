"""Real Unix transport, exact ABI, durable state and authenticated preview input."""
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import uuid4

from proposal import parse,digest,encode_proposal
from service_contract import request,validate_response,ABIError
from planning_fixture import A,B,C,E,CAT,LID,fixture_catalog,fixture_host,fixture_policy,fixture_request
from rgd_registry import core as legacy
from rgd_module_manager import installation as inst
from rgd_module_manager.jobs import JobJournal
from rgd_module_manager.service import ManagerService
from rgd_module_manager.transport import UnixServer,call,TransportError,peer_uid
from rgd_module_manager.planning import open_planning_session
from test_installation import inputs
from test_trusted_review import CatalogFixture
from test_catalog_preview import preview_metadata
from tools.review_trusted_candidate import MemoryMetadata,BASE

class Base(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rgd-abi-");self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.sock=self.root/"manager.sock"
        self.engine=inst.InstallationEngine(self.root)
        self.journal=JobJournal.initialize(self.engine)
        self.item=legacy.catalog()[0]
        self.key={"module_id":self.item["id"],"module_version":self.item["version"]}
    def submit(self,extra=b""):
        args=inputs(self.root,self.item)
        args["policy_raw"]+=extra
        p=self.engine.prepare(**args)
        return self.journal.submit(job_id=uuid4().hex,plan_raw=p,confirmation=inst.approval_phrase(p),**args)
    def q(self,method,params):return request(uuid4().hex,method,params)

class SocketTests(Base):
    def start(self):
        script="""from pathlib import Path
import sys
from rgd_module_manager.installation import InstallationEngine
from rgd_module_manager.jobs import JobJournal
from rgd_module_manager.service import ManagerService
from rgd_module_manager.transport import UnixServer
e=InstallationEngine(sys.argv[1]);j=JobJournal(e)
with UnixServer(sys.argv[2],ManagerService(e,j),io_timeout=.35) as s:
    print('READY',flush=True)
    try:s.serve_forever()
    except KeyboardInterrupt:pass
"""
        self.proc=subprocess.Popen([sys.executable,"-u","-c",script,str(self.root),str(self.sock)],
                                   stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.addCleanup(self.stop)
        self.assertTrue(select.select([self.proc.stdout],[],[],8)[0],"startup timeout")
        self.assertEqual(self.proc.stdout.readline(),b"READY\n")
    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGINT)
            try:self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=5)
        self.proc.stdout.close();self.proc.stderr.close()
    def rpc(self,method,params):
        q=self.q(method,params)
        return validate_response(q,call(self.sock,q))
    def invalid(self,wire,*,half_close=True):
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(4);conn.connect(str(self.sock))
            conn.sendall(wire)
            if half_close:conn.shutdown(socket.SHUT_WR)
            try:self.assertEqual(conn.recv(1),b"")
            except ConnectionResetError:pass
    def test_real_process_discovery_status_and_peer_identity(self):
        self.start()
        d=self.rpc("manager.describe",{})
        self.assertFalse(d["result"]["mutation_supported"])
        self.assertEqual(d["result"]["mode"],"READ_ONLY")
        self.assertEqual(d["result"]["discovery_sources"],["LEGACY_LOCAL"])
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.connect(str(self.sock));self.assertEqual(peer_uid(conn),os.geteuid())
        catalog=self.rpc("discovery.list",{"source_kind":"LEGACY_LOCAL"})
        self.assertEqual(catalog["result"]["entries"][0]["local_status"]["installation"],"absent")
        item=self.rpc("discovery.status",{"source_kind":"LEGACY_LOCAL",**self.key})
        self.assertEqual(item["result"]["entry"],catalog["result"]["entries"][0])
        life=self.rpc("lifecycle.status",self.key)["result"]
        self.assertEqual((life["installation"],life["activation"],life["execution"],life["health"]),
                         ("absent","disabled","unknown","unknown"))
        self.assertEqual(d["service_instance_id"],item["service_instance_id"])
        self.assertEqual(self.sock.stat().st_mode&0o777,0o600)
    def test_durable_jobs_paginated_no_raw_plan_or_policy(self):
        first=self.submit();self.journal.cancel(first["job_id"]);second=self.submit(b" ")
        before=self.journal.path.read_bytes();self.start()
        page=self.rpc("jobs.list",{"after_job_id":None,"limit":1})["result"]
        self.assertEqual(len(page["jobs"]),1)
        cursor=page["next_after_job_id"];self.assertIsNotNone(cursor)
        rest=self.rpc("jobs.list",{"after_job_id":cursor,"limit":1})["result"]
        self.assertIsNone(rest["next_after_job_id"])
        self.assertEqual({page["jobs"][0]["job_id"],rest["jobs"][0]["job_id"]},
                         {first["job_id"],second["job_id"]})
        r=self.rpc("jobs.get",{"job_id":second["job_id"]})
        self.assertEqual(r["result"]["state"],"QUEUED")
        self.assertNotIn("policy_raw",r["result"])
        self.assertNotIn("plan_raw",r["result"])
        self.assertEqual(before,self.journal.path.read_bytes())
        self.assertEqual(self.journal.get(second["job_id"])["state"],"QUEUED")
    def test_fixed_errors_no_fallback(self):
        self.start()
        for method,params,code in (
            ("jobs.get",{"job_id":"f"*32},"NOT_FOUND"),
            ("discovery.status",{"source_kind":"LEGACY_LOCAL","module_id":"org.example.missing","module_version":"1.0.0"},"NOT_FOUND"),
            ("discovery.list",{"source_kind":"CATALOG_PREVIEW"},"SOURCE_UNAVAILABLE"),
            ("planning.preview",{"catalog_sha256":"sha256:"+"a"*64,"request":fixture_request([A])},"SOURCE_UNAVAILABLE")):
            with self.subTest(method=method):
                r=self.rpc(method,params);self.assertEqual(r["error"],{"code":code});self.assertIsNone(r["result"])
    def test_cli_real_consumer_and_error_exit(self):
        self.start()
        cmd=[sys.executable,"-m","rgd_module_manager.consumer_cli","--socket",str(self.sock)]
        p=subprocess.run(cmd+["describe"],capture_output=True,timeout=10)
        self.assertEqual(p.returncode,0,p.stderr.decode())
        self.assertEqual(parse(p.stdout)["result"]["abi_version"],"0.1.0")
        p=subprocess.run(cmd+["job","f"*32],capture_output=True,timeout=10)
        self.assertEqual(p.returncode,2)
        self.assertEqual(parse(p.stdout)["error"],{"code":"NOT_FOUND"})
    def test_invalid_json_duplicate_keys_and_mutation_no_response(self):
        self.start()
        good=self.q("manager.describe",{})
        mut=parse(good);mut["method"]="jobs.run"
        for raw in (b'{"x":1,"x":2}',b'{',encode_proposal(mut),good+b"\x00"):
            with self.subTest(raw=raw[:30]):
                self.invalid(struct.pack("!I",len(raw))+raw)
        self.assertEqual(self.rpc("manager.describe",{})["status"],"OK")
    def test_frame_zero_oversize_truncated_and_trailing_rejected(self):
        self.start()
        q=self.q("manager.describe",{})
        for wire in (struct.pack("!I",0),struct.pack("!I",65537),b"\x00\x00",
                     struct.pack("!I",len(q)+1)+q,struct.pack("!I",len(q))+q+b"x"):
            with self.subTest(wire=wire[:10]):self.invalid(wire)
        self.assertEqual(self.rpc("manager.describe",{})["status"],"OK")
    def test_missing_half_close_times_out_then_service_works(self):
        self.start();q=self.q("manager.describe",{})
        self.invalid(struct.pack("!I",len(q))+q,half_close=False)
        self.assertEqual(self.rpc("manager.describe",{})["status"],"OK")
    def test_socket_permissions_and_existing_endpoint_refused(self):
        self.sock.write_text("do not delete")
        with self.assertRaisesRegex(TransportError,"SOCKET_ALREADY_EXISTS"):
            with UnixServer(self.sock,ManagerService(self.engine,self.journal)):pass
        self.assertEqual(self.sock.read_text(),"do not delete");self.sock.unlink()
        self.root.chmod(0o755)
        try:
            with self.assertRaisesRegex(TransportError,"PRIVATE_SOCKET_DIRECTORY_REQUIRED"):
                UnixServer(self.sock,ManagerService(self.engine,self.journal))
        finally:self.root.chmod(0o700)
    def test_wrong_server_peer_simulated_rejected(self):
        self.start()
        with patch("rgd_module_manager.transport.peer_uid",return_value=os.geteuid()+1):
            with self.assertRaisesRegex(TransportError,"SERVER_PEER_REJECTED"):
                call(self.sock,self.q("manager.describe",{}))
        self.assertEqual(self.rpc("manager.describe",{})["status"],"OK")
    def test_explicit_service_restart_instance_changes_no_job_replay(self):
        self.submit();self.start()
        old=self.rpc("manager.describe",{})["service_instance_id"];self.stop()
        self.assertFalse(self.sock.exists())
        self.start();new=self.rpc("manager.describe",{})["service_instance_id"]
        self.assertNotEqual(old,new)
        self.assertEqual(self.rpc("jobs.list",{"after_job_id":None,"limit":32})["result"]["jobs"][0]["state"],"QUEUED")

class DispatchTests(Base):
    def test_read_only_dispatch_no_mutation_calls(self):
        s=ManagerService(self.engine,self.journal)
        with patch.object(self.engine,"apply",side_effect=AssertionError("install")),\
             patch.object(self.journal,"run",side_effect=AssertionError("run")),\
             patch.object(self.journal,"reconcile",side_effect=AssertionError("recovery")),\
             patch.object(s._life,"start",side_effect=AssertionError("start")):
            for method,params in (("manager.describe",{}),("discovery.list",{"source_kind":"LEGACY_LOCAL"}),
                                  ("jobs.list",{"after_job_id":None,"limit":32}),("lifecycle.status",self.key)):
                q=self.q(method,params);self.assertEqual(validate_response(q,s.handle(q))["status"],"OK")
    def test_invalid_request_before_any_backend(self):
        s=ManagerService(self.engine,self.journal);q=parse(self.q("manager.describe",{}));q["method"]="install"
        with patch.object(s,"_dispatch",side_effect=AssertionError("dispatch")),self.assertRaises(ABIError):
            s.handle(encode_proposal(q))
    def test_backend_exception_redacted(self):
        s=ManagerService(self.engine,self.journal);q=self.q("jobs.list",{"after_job_id":None,"limit":32})
        with patch.object(self.journal,"list",side_effect=OSError("/private/secret")):
            r=s.handle(q)
        self.assertEqual(validate_response(q,r)["error"],{"code":"BACKEND_UNAVAILABLE"})
        self.assertNotIn(b"/private",r)
    def test_oversized_response_fails_closed_not_truncated(self):
        s=ManagerService(self.engine,self.journal);q=self.q("manager.describe",{})
        with patch.object(s,"_dispatch",return_value={"excess":"x"*65536}):
            r=validate_response(q,s.handle(q))
        self.assertEqual(r["error"],{"code":"RESPONSE_LIMIT"})
    def test_signed_preview_graph_through_real_socket(self):
        graph={A:[B,C],B:[E],C:[E],E:[]}
        cat=fixture_catalog(graph);raw=encode_proposal(cat)
        owner=CatalogFixture();cache=self.root/"cache";cache.mkdir()
        session=open_planning_session(catalog_raw=raw,catalog_id=CAT,ledger_id=LID,cache_dir=cache,
            metadata_base_url=BASE,fetcher=MemoryMetadata(preview_metadata(owner,raw,1)),
            bootstrap=owner.bootstrap,prior_raw=None)
        host=encode_proposal(fixture_host());policy=encode_proposal(fixture_policy(sorted(graph)))
        service=ManagerService(self.engine,self.journal,preview_session=session,host_raw=host,policy_raw=policy)
        def exchange(method,params):
            q=self.q(method,params)
            with UnixServer(self.sock,service) as server:
                th=threading.Thread(target=server.serve_one);th.start()
                try:return validate_response(q,call(self.sock,q))
                finally:th.join(timeout=5);self.assertFalse(th.is_alive())
        d=exchange("manager.describe",{})["result"]
        self.assertEqual(d["preview_snapshot_sha256"],digest(raw))
        self.assertEqual(exchange("discovery.list",{"source_kind":"CATALOG_PREVIEW"})["result"]["source_sha256"],digest(raw))
        result=exchange("planning.preview",{"catalog_sha256":digest(raw),"request":fixture_request([A])})["result"]
        expected=session.plan(host_raw=host,policy_raw=policy,request_raw=encode_proposal(fixture_request([A])))
        self.assertEqual(encode_proposal(result["lock"]),expected)
        self.assertEqual(result["lock_sha256"],digest(expected))
        self.assertEqual([(x["module_id"],x["module_version"]) for x in result["lock"]["releases"]],[E,B,C,A])
        self.assertFalse(result["lock"]["installable"])
        r=exchange("planning.preview",{"catalog_sha256":"sha256:"+"f"*64,"request":fixture_request([A])})
        self.assertEqual(r["error"],{"code":"CATALOG_CHANGED"})

if __name__=="__main__":unittest.main(verbosity=2)
