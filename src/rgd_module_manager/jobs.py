"""Local durable job journal. No automatic execution, retry or recovery cleanup.

Trusted private Linux prefix, cooperative Manager writers, single local owner.
SQLite stores exact approved inputs and append-only state events. This is not
the Registry ledger, an authenticated audit log, or a distributed queue.
"""
from __future__ import annotations
from contextlib import contextmanager
from pathlib import Path
import os
import stat
import sqlite3
import re
import uuid

from proposal import parse,digest,encode_proposal
from . import installation as inst

MAX_JOBS=256
MAX_EVENTS=MAX_JOBS*5
JOB_ID=re.compile(r"[a-f0-9]{32}")
NEXT={"QUEUED":{"RUNNING","CANCELLED"},"RUNNING":{"SUCCEEDED","FAILED","INTERRUPTED","RECOVERY_REQUIRED"},
      "RECOVERY_REQUIRED":{"SUCCEEDED","INTERRUPTED"}}
TERMINAL={"SUCCEEDED","FAILED","INTERRUPTED","CANCELLED"}
DDL="""
CREATE TABLE scope (singleton INTEGER PRIMARY KEY CHECK(singleton=1), prefix_sha256 TEXT NOT NULL);
CREATE TABLE jobs (job_id TEXT PRIMARY KEY, plan_sha256 TEXT NOT NULL UNIQUE,
 plan_raw BLOB NOT NULL, policy_raw BLOB NOT NULL, request_raw BLOB NOT NULL);
CREATE TABLE events (seq INTEGER PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(job_id),
 state TEXT NOT NULL, reason TEXT NOT NULL, receipt_raw BLOB);
CREATE TABLE lifecycle_events (seq INTEGER PRIMARY KEY, kind TEXT NOT NULL,
 policy_raw BLOB NOT NULL, run_id TEXT);
CREATE TRIGGER lifecycle_no_update BEFORE UPDATE ON lifecycle_events BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER lifecycle_no_delete BEFORE DELETE ON lifecycle_events BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER scope_no_update BEFORE UPDATE ON scope BEGIN SELECT RAISE(ABORT,'immutable scope'); END;
CREATE TRIGGER scope_no_delete BEFORE DELETE ON scope BEGIN SELECT RAISE(ABORT,'immutable scope'); END;
CREATE TRIGGER jobs_no_update BEFORE UPDATE ON jobs BEGIN SELECT RAISE(ABORT,'immutable job'); END;
CREATE TRIGGER jobs_no_delete BEFORE DELETE ON jobs BEGIN SELECT RAISE(ABORT,'immutable job'); END;
CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append only'); END;
"""
REASONS={"QUEUED":{"EXPLICIT_SUBMISSION"},"RUNNING":{"EXPLICIT_RUN"},"CANCELLED":{"EXPLICIT_CANCEL"},
         "SUCCEEDED":{"RECEIPT_VERIFIED"},"FAILED":{"ENGINE_REJECTED_NO_FINAL"},
         "INTERRUPTED":{"NO_COMMIT_EVIDENCE"},"RECOVERY_REQUIRED":{"AMBIGUOUS_LOCAL_STATE"}}

class JobError(ValueError):pass
def need(ok,code):
    if not ok:raise JobError(code)
def valid_id(jid):
    need(type(jid) is str and JOB_ID.fullmatch(jid),"JOB_ID_INVALID")

def check_receipt(raw,plan_raw):
    p=parse(plan_raw);r=parse(raw)
    if p["schema_version"] in inst.WHEEL_PLANS:
        from .wheel_review import receipt
        need(raw==encode_proposal(receipt(plan_raw)),"JOB_RECEIPT_MISMATCH")
        return r
    need(type(r) is dict and r.get("schema_version")==inst.RECEIPT
         and r.get("plan_sha256")==digest(plan_raw)
         and all(r.get(k)==p[k] for k in ("module_id","module_version","mode","descriptor_sha256","source_commit"))
         and r.get("local_installation_state")==("ready" if p["mode"]=="build" else "source_only")
         and r.get("local_installation_committed") is True
         and all(r.get(k) is False for k in ("publisher_verified","build_provenance_verified",
             "publication_committed","runtime_evaluated","actuation_enabled","grants_authority")),
         "JOB_RECEIPT_MISMATCH")
    return r

class JobJournal:
    def __init__(self,engine,*,read_only=False):
        self._read_only=read_only
        self.engine=engine;self.root=inst.trusted_prefix(engine.root)
        self.path=self.root/".rgd-manager-jobs.sqlite"
        with self._db() as db:self._audit(db)
    @classmethod
    def initialize(cls,engine):
        root=inst.trusted_prefix(engine.root)
        path=root/".rgd-manager-jobs.sqlite"
        try:
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
        except OSError as e:raise JobError("JOB_JOURNAL_CREATE_FAILED") from e
        db=None
        try:
            db=sqlite3.connect(path,isolation_level=None)
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("PRAGMA synchronous=FULL")
            db.executescript("BEGIN IMMEDIATE;\n"+DDL)
            db.execute("INSERT INTO scope VALUES (1,?)",(inst.prefix_digest(root),))
            db.execute("PRAGMA user_version=1");db.commit()
            inst.fsync_dir(root)
        except (OSError,sqlite3.Error) as e:raise JobError("JOB_JOURNAL_CREATE_FAILED") from e
        finally:
            if db is not None:db.close()
        return cls(engine)
    def require_quiescent(self):
        need(not any(os.path.lexists(str(self.path)+ext) for ext in ("-journal","-wal","-shm")),
             "JOURNAL_RECOVERY_REQUIRED")
    @contextmanager
    def _db(self,write=False):
        db=None
        try:
            inst.trusted_prefix(self.root)
            s=self.path.lstat()
            need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1
                 and not s.st_mode&0o077,"JOB_JOURNAL_UNSAFE")
            need(not (write and self._read_only),"JOB_JOURNAL_READ_ONLY")
            if self._read_only:self.require_quiescent()
            mode="ro" if self._read_only else "rw"
            db=sqlite3.connect(self.path.as_uri()+"?mode="+mode,uri=True,isolation_level=None,timeout=5)
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON");db.execute("PRAGMA recursive_triggers=ON")
            db.execute("PRAGMA synchronous=FULL")
            need(db.execute("PRAGMA journal_mode").fetchone()[0]=="delete","JOB_JOURNAL_MODE")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except (OSError,sqlite3.Error) as e:raise JobError("JOB_JOURNAL_STORAGE_FAILURE") from e
        finally:
            if db is not None:db.close()
    @contextmanager
    def _coordinator(self):
        """Different lock from installer, held over entire external operation."""
        import fcntl
        fd=None
        try:
            inst.trusted_prefix(self.root)
            fd=os.open(self.root/".rgd-manager-jobs.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600)
            s=os.fstat(fd)
            need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and not s.st_mode&0o077,
                 "JOB_LOCK_UNSAFE")
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError as e:raise JobError("JOB_BUSY") from e
            # The on-demand supervisor can retain this same open-file lock
            # until its isolated child exits, including across owner death.
            yield fd
        except OSError as e:raise JobError("JOB_LOCK_FAILED") from e
        finally:
            if fd is not None:os.close(fd)
    def _audit(self,db):
        need(db.execute("PRAGMA user_version").fetchone()[0]==1,"JOB_JOURNAL_VERSION")
        scope=db.execute("SELECT * FROM scope LIMIT 2").fetchall()
        need(len(scope)==1 and scope[0]["singleton"]==1 and scope[0]["prefix_sha256"]==inst.prefix_digest(self.root),"JOB_SCOPE_MISMATCH")
        triggers={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        need({"scope_no_update","scope_no_delete","jobs_no_update","jobs_no_delete","events_no_update","events_no_delete","lifecycle_no_update","lifecycle_no_delete"}<=triggers,"JOB_JOURNAL_SCHEMA")
        jobs={r["job_id"]:r for r in db.execute("SELECT * FROM jobs LIMIT ?",(MAX_JOBS+1,))}
        need(len(jobs)<=MAX_JOBS,"JOB_LIMIT")
        wheel_jobs=[]
        for jid,j in jobs.items():
            valid_id(jid);p=parse(j["plan_raw"])
            if p["schema_version"] in inst.WHEEL_PLANS:
                from .wheel_review import audit
                audit(j,self.root)
                wheel_jobs.append(jid)
                continue
            inst.policy_from_bytes(j["policy_raw"]);rq=inst.request_from_bytes(j["request_raw"])
            need(p["schema_version"]==inst.PLAN and p["prefix_sha256"]==inst.prefix_digest(self.root)
                 and p["grants_authority"] is False and j["plan_sha256"]==digest(j["plan_raw"])
                 and p["policy_sha256"]==digest(j["policy_raw"]) and p["request_sha256"]==digest(j["request_raw"])
                 and all(p[k]==rq[k] for k in ("module_id","module_version","mode")),"JOB_INPUT_MISMATCH")
        states={};seq=0
        for row in db.execute("SELECT * FROM events ORDER BY seq LIMIT ?",(MAX_EVENTS+1,)):
            seq+=1;jid=row["job_id"];state=row["state"];previous=states.get(jid)
            need(seq<=MAX_EVENTS and row["seq"]==seq and jid in jobs
                 and row["reason"] in REASONS.get(state,set()),"JOB_HISTORY_INVALID")
            need(state=="QUEUED" if previous is None else state in NEXT.get(previous["state"],set()),"JOB_TRANSITION_INVALID")
            if state=="SUCCEEDED":check_receipt(row["receipt_raw"],jobs[jid]["plan_raw"])
            else:need(row["receipt_raw"] is None,"JOB_HISTORY_INVALID")
            states[jid]=row
        need(set(states)==set(jobs),"JOB_HISTORY_INCOMPLETE")
        need(sum(r["state"] in ("QUEUED","RUNNING","RECOVERY_REQUIRED") for r in states.values())<=1,"JOB_ACTIVE_CONFLICT")
        for jid in wheel_jobs:
            from .wheel_review import verify_proof
            for phase in ("submit","run"):
                proof=self._operation_proof(db,jid,phase)
                expected=phase=="submit" or states[jid]["state"] not in ("QUEUED","CANCELLED")
                need(expected==(proof is not None),"JOB_APPROVAL_HISTORY")
                if expected:verify_proof(proof,jid,jobs[jid]["plan_raw"])
        return jobs,states,seq
    def _append(self,db,jid,state,reason,receipt=None):
        jobs,states,seq=self._audit(db)
        need(jid in jobs and state in NEXT.get(states[jid]["state"],set()),"JOB_TRANSITION_INVALID")
        if state=="SUCCEEDED":check_receipt(receipt,jobs[jid]["plan_raw"])
        db.execute("INSERT INTO events VALUES (?,?,?,?,?)",(seq+1,jid,state,reason,receipt))
    def _result(self,j,ev):
        p=parse(j["plan_raw"])
        version="0.2" if p["schema_version"] in inst.WHEEL_PLANS else "0.1"
        return {"schema_version":f"openrgd.local-install-job.v{version}-candidate",
                "job_id":j["job_id"],"module_id":p["module_id"],"module_version":p["module_version"],
                "mode":p["mode"],"plan_sha256":j["plan_sha256"],"state":ev["state"],
                "reason":ev["reason"],"event_sequence":ev["seq"],
                "receipt_sha256":None if ev["receipt_raw"] is None else digest(ev["receipt_raw"]),
                "auto_retry":False,"grants_authority":False}
    def get(self,jid):
        valid_id(jid)
        with self._db() as db:
            jobs,states,_=self._audit(db);need(jid in jobs,"JOB_NOT_FOUND")
            return self._result(jobs[jid],states[jid])
    def list(self):
        with self._db() as db:
            jobs,states,_=self._audit(db)
            return [self._result(jobs[k],states[k]) for k in sorted(jobs)]
    @staticmethod
    def _operation_proof(db,jid,phase):
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='operation_approvals'").fetchone():
            return None
        row=db.execute("SELECT proof FROM operation_approvals WHERE job_id=? AND phase=?",(jid,phase)).fetchone()
        return None if row is None else row[0]
    @staticmethod
    def _record_proof(db,jid,phase,proof):
        # Additive, in the very same IMMEDIATE transaction as the job event.
        # Ordinary v1 readers and local jobs need no migration or extra store.
        need(type(proof) is bytes and 0<len(proof)<=4096,"JOB_PROOF_INVALID")
        db.execute("""CREATE TABLE IF NOT EXISTS operation_approvals (
          job_id TEXT NOT NULL REFERENCES jobs(job_id), phase TEXT NOT NULL CHECK(phase IN ('submit','run')),
          proof BLOB NOT NULL, PRIMARY KEY(job_id,phase))""")
        for action in ("UPDATE","DELETE"):
            db.execute(f"""CREATE TRIGGER IF NOT EXISTS approval_no_{action} BEFORE {action}
                ON operation_approvals BEGIN SELECT RAISE(ABORT,'immutable approval'); END""")
        db.execute("INSERT INTO operation_approvals VALUES (?,?,?)",(jid,phase,proof))
    def operation(self,jid):
        """One audited snapshot. Only the owner may interpret the private proof."""
        valid_id(jid)
        with self._db() as db:
            jobs,states,_=self._audit(db)
            if jid not in jobs:return None
            proofs=[self._operation_proof(db,jid,phase) for phase in ("submit","run")]
            if any(proofs) and parse(jobs[jid]["plan_raw"])["schema_version"] not in inst.WHEEL_PLANS:
                from .operation_contract import verify_proof
                for proof in proofs:
                    if proof is not None:verify_proof(proof,jid,jobs[jid]["plan_raw"])
            return self._result(jobs[jid],states[jid]),states[jid]["receipt_raw"],*proofs
    def _approval(self,jid,plan_raw,authorize):
        if parse(plan_raw)["schema_version"] in inst.WHEEL_PLANS:
            from .wheel_review import LocalApproval
            need(type(authorize) is LocalApproval and authorize.engine is self.engine,
                 "JOB_OPERATOR_APPROVAL_REQUIRED")
            return authorize.check(jid,plan_raw)
        return None if authorize is None else authorize()

    def verify_installation(self,jid):
        """Compare a historical wheel success to current bytes. Never rewrite history."""
        valid_id(jid)
        with self._coordinator(),inst.writer_lock(self.root),self._db() as db:
            jobs,states,_=self._audit(db)
            need(jid in jobs and states[jid]["state"]=="SUCCEEDED","JOB_NO_RECEIPT")
            raw=jobs[jid]["plan_raw"]
            need(parse(raw)["schema_version"] in inst.WHEEL_PLANS,"WHEEL_JOB_REQUIRED")
            receipt=self.engine.wheel_receipt(raw)
            need(encode_proposal(receipt)==states[jid]["receipt_raw"],"JOB_RECEIPT_MISMATCH")
            return receipt

    def companion_receipt(self,jid):
        """Trusted local handoff only. Rebuild under both locks and an authenticated catalog session."""
        from .application_installation import handoff
        valid_id(jid)
        with self._coordinator(),inst.writer_lock(self.root),self._db() as db:
            jobs,states,_=self._audit(db)
            need(jid in jobs and states[jid]["state"]=="SUCCEEDED","JOB_NO_RECEIPT")
            return handoff(self.engine,jobs[jid],states[jid],self._operation_proof(db,jid,"submit"),
                           self._operation_proof(db,jid,"run"))

    def submit(self,*,job_id,plan_raw,policy_raw,request_raw,confirmation,authorize=None):
        valid_id(job_id)
        with self._coordinator(),self._db(True) as db:
            jobs,states,seq=self._audit(db)
            if job_id in jobs:
                j=jobs[job_id]
                proof=self._operation_proof(db,job_id,"submit")
                need(proof==self._approval(job_id,j["plan_raw"],authorize),"JOB_IDEMPOTENCY_CONFLICT")
                need((plan_raw,policy_raw,request_raw)==(j["plan_raw"],j["policy_raw"],j["request_raw"])
                     and confirmation==inst.approval_phrase(j["plan_raw"]),"JOB_IDEMPOTENCY_CONFLICT")
                return self._result(j,states[job_id])
            need(len(jobs)<MAX_JOBS,"JOB_LIMIT")
            need(not any(e["state"] not in TERMINAL for e in states.values()),"JOB_ACTIVE")
            need(not any(j["plan_sha256"]==digest(plan_raw) for j in jobs.values()),"JOB_PLAN_ALREADY_RECORDED")
            expected=self.engine.prepare(policy_raw=policy_raw,request_raw=request_raw)
            need(plan_raw==expected and confirmation==inst.approval_phrase(expected),"JOB_APPROVAL_MISMATCH")
            db.execute("INSERT INTO jobs VALUES (?,?,?,?,?)",(job_id,digest(plan_raw),plan_raw,policy_raw,request_raw))
            proof=self._approval(job_id,expected,authorize)
            if authorize is not None:self._record_proof(db,job_id,"submit",proof)
            db.execute("INSERT INTO events VALUES (?,?,?,?,NULL)",(seq+1,job_id,"QUEUED","EXPLICIT_SUBMISSION"))
        return self.get(job_id)
    def cancel(self,jid):
        valid_id(jid)
        with self._coordinator(),self._db(True) as db:
            self._append(db,jid,"CANCELLED","EXPLICIT_CANCEL")
        return self.get(jid)
    def _reconcile_evidence(self,j,*,failure=False):
        """Under both writer boundaries; never delete or execute."""
        p=parse(j["plan_raw"]);key=p["module_id"],p["module_version"]
        final=self.root/"modules"/key[0]/key[1]
        try:
            for parent in (final.parent.parent,final.parent):
                if inst.exists(parent):inst.private_dir(parent)
            orphan=inst.exists(final.parent) and any(x.name.startswith(inst.STAGE_PREFIX) for x in final.parent.iterdir())
            if orphan:return "RECOVERY_REQUIRED","AMBIGUOUS_LOCAL_STATE",None
            if inst.exists(final):
                if p["schema_version"]==inst.APPLICATION_WHEEL_PLAN:
                    from .application_installation import current_installation
                    receipt,_=current_installation(self.engine,j)
                elif p["schema_version"] in inst.WHEEL_PLANS:
                    receipt=self.engine.wheel_receipt(j["plan_raw"])
                else:
                    receipt=self.engine.receipt(*key)
                r=encode_proposal(receipt)
                check_receipt(r,j["plan_raw"])
                # Recover durable directory entry after possible lost ACK.
                inst.fsync_dir(final.parent)
                return "SUCCEEDED","RECEIPT_VERIFIED",r
            return ("FAILED","ENGINE_REJECTED_NO_FINAL",None) if failure else ("INTERRUPTED","NO_COMMIT_EVIDENCE",None)
        except (OSError,ValueError,KeyError,TypeError):
            return "RECOVERY_REQUIRED","AMBIGUOUS_LOCAL_STATE",None
    def _finish(self,jid,j,*,failure=False):
        # If an unrelated cooperating direct installer holds the prefix lock,
        # leave RUNNING for later recovery instead of guessing.
        with inst.writer_lock(self.root):
            state,reason,raw=self._reconcile_evidence(j,failure=failure)
            with self._db(True) as db:
                _,states,_=self._audit(db)
                if states[jid]["state"]=="RECOVERY_REQUIRED" and state=="RECOVERY_REQUIRED":
                    return
                self._append(db,jid,state,reason,raw)
    def run(self,jid,*,policy_raw,request_raw,confirmation,authorize=None,on_running=None):
        """Explicit run only; no worker threads or automatic retry."""
        valid_id(jid)
        with self._coordinator():
            with self._db(True) as db:
                jobs,states,_=self._audit(db);need(jid in jobs,"JOB_NOT_FOUND")
                j=jobs[jid];need(states[jid]["state"]=="QUEUED","JOB_NOT_QUEUED")
                need((policy_raw,request_raw)==(j["policy_raw"],j["request_raw"])
                     and confirmation==inst.approval_phrase(j["plan_raw"]),"JOB_APPROVAL_MISMATCH")
                need(self.engine.prepare(policy_raw=policy_raw,request_raw=request_raw)==j["plan_raw"],"JOB_PLAN_CHANGED")
                proof=self._operation_proof(db,jid,"submit")
                need((proof is None)==(authorize is None),"JOB_OPERATOR_APPROVAL_REQUIRED")
                execution=self._approval(jid,j["plan_raw"],authorize)
                self._append(db,jid,"RUNNING","EXPLICIT_RUN")
                if authorize is not None:self._record_proof(db,jid,"run",execution)
            if on_running is not None:on_running()
            failure=False
            try:
                if parse(j["plan_raw"])["schema_version"] in inst.WHEEL_PLANS:
                    self.engine._apply_wheels(j,authorize)
                else:
                    self.engine.apply(plan_raw=j["plan_raw"],policy_raw=policy_raw,request_raw=request_raw,
                                      confirmation=confirmation)
            except inst.InstallError:
                failure=True
            self._finish(jid,j,failure=failure)
        return self.get(jid)
    def reconcile(self,jid):
        """Explicit restart recovery. Queued stays queued. No replay or removal."""
        valid_id(jid)
        with self._coordinator():
            with self._db() as db:
                jobs,states,_=self._audit(db);need(jid in jobs,"JOB_NOT_FOUND")
                state=states[jid]["state"];j=jobs[jid]
            if state in ("RUNNING","RECOVERY_REQUIRED"):self._finish(jid,j)
        return self.get(jid)
