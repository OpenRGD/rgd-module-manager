"""Explicit local activation configuration and passive child supervision.

No generic execution API, provider services, arbitrary commands,
auto-start, auto-restart, PID adoption or physical permission. The trusted
operator registers a reviewed adapter in-process; CI uses only a synthetic
passive child. A separate local one-shot profile gates installed CLI commands.
"""
from __future__ import annotations
from dataclasses import dataclass
import os
import re
import signal
import subprocess
import uuid

from proposal import digest,encode_proposal
from planning_contract import checked
from . import installation as inst
from .jobs import JobError,need,valid_id

POLICY="openrgd.passive-lifecycle-policy.v0.1-candidate"
ADAPTER_ID=re.compile(r"[a-z][a-z0-9]*(?:\.[a-z][a-z0-9-]*){2,}")
LIMIT=1024
ACTIVE={"INTENT","STARTED","STOP_REQUESTED","CLI_INTENT","CLI_DISPATCH"}
HEALTH={"healthy","degraded","unhealthy","unknown"}

def policy(raw):
    p=inst.shape(raw,("schema_version","prefix_sha256","module_id","module_version",
        "receipt_sha256","adapter_id","allow_enable","allow_start","grants_authority"),POLICY)
    inst.exact_key(p["module_id"],p["module_version"])
    need(inst.sha_ok(p["prefix_sha256"]) and inst.sha_ok(p["receipt_sha256"])
         and type(p["adapter_id"]) is str and len(p["adapter_id"])<=200 and ADAPTER_ID.fullmatch(p["adapter_id"])
         and type(p["allow_enable"]) is bool and type(p["allow_start"]) is bool,"LIFECYCLE_POLICY_INVALID")
    return p

def key(p):return p["module_id"],p["module_version"]

def confirmation(action,raw):
    need(action in ("ENABLE","DISABLE","START"),"LIFECYCLE_ACTION_INVALID")
    p=policy(raw)
    return f'{action} {p["module_id"]}@{p["module_version"]} {digest(raw)}'

@dataclass(frozen=True)
class PassiveAdapter:
    """Trusted owner code, not a producer manifest or a sandbox.

    launch() returns one direct subprocess.Popen child, using reviewed fixed
    arguments and environment. probe(child) returns a scoped health state.
    Both callbacks are trusted and must be bounded; no untrusted adapter import.
    """
    adapter_id: str
    launch: object
    probe: object

class Lifecycle:
    def __init__(self,journal):
        self.journal=journal
        self.engine=journal.engine
        self._owner_pid=os.getpid()
        self._cli_review=None
        self._child=None
        self._pidfd=None
        self._run=None
        self._adapter=None
        with journal._db() as db:self._audit(db)

    def _owner(self):
        need(os.getpid()==self._owner_pid,"LIFECYCLE_SUPERVISOR_OWNER_REQUIRED")

    def _audit(self,db,*,journal=None):
        jobs,states,_=self.journal._audit(db) if journal is None else journal
        enabled={};runs={};seen=set();seq=0
        for e in db.execute("SELECT * FROM lifecycle_events ORDER BY seq LIMIT ?",(LIMIT+1,)):
            seq+=1;kind=e["kind"];rid=e["run_id"]
            need(seq<=LIMIT and e["seq"]==seq,"LIFECYCLE_HISTORY_INVALID")
            if kind.startswith("CLI_"):
                from .cli_execution import audit_event
                audit_event(e,jobs,states,runs,seen)
                continue
            p=policy(e["policy_raw"]);k=key(p)
            need(p["prefix_sha256"]==inst.prefix_digest(self.engine.root),"LIFECYCLE_HISTORY_INVALID")
            prev=runs.get(k);active=prev is not None and prev["kind"] in ACTIVE
            if kind=="ENABLE":
                need(rid is None and k not in enabled and not active and p["allow_enable"],"LIFECYCLE_TRANSITION_INVALID")
                enabled[k]=e["policy_raw"]
            elif kind=="DISABLE":
                need(rid is None and k in enabled and enabled[k]==e["policy_raw"] and not active,"LIFECYCLE_TRANSITION_INVALID")
                del enabled[k]
            elif kind=="INTENT":
                valid_id(rid)
                need(not any(x["kind"] in ACTIVE for x in runs.values()) and rid not in seen
                     and enabled.get(k)==e["policy_raw"] and p["allow_start"],"LIFECYCLE_TRANSITION_INVALID")
                seen.add(rid);runs[k]=e
            elif kind in ("STARTED","STOP_REQUESTED","EXITED_OK","EXITED_ERROR","EXITED_STOPPED"):
                allowed={"STARTED":{"INTENT"},"STOP_REQUESTED":{"STARTED"},
                         "EXITED_OK":{"STARTED"},"EXITED_ERROR":{"STARTED","STOP_REQUESTED"},
                         "EXITED_STOPPED":{"STOP_REQUESTED"}}
                need(active and prev["run_id"]==rid and prev["policy_raw"]==e["policy_raw"]
                     and prev["kind"] in allowed[kind],"LIFECYCLE_TRANSITION_INVALID")
                runs[k]=e
            else:raise JobError("LIFECYCLE_HISTORY_INVALID")
        return enabled,runs,seq

    def _append(self,db,seq,kind,raw,rid=None):
        # Reserve capacity before INTENT for STARTED, STOP_REQUESTED and exit.
        need(seq<LIMIT,"LIFECYCLE_LIMIT")
        db.execute("INSERT INTO lifecycle_events VALUES (?,?,?,?)",(seq+1,kind,raw,rid))
        self._audit(db)

    def cli_commands(self,job_id):
        """Read the current authenticated D.4J command offer. No grant."""
        from .cli_execution import commands
        return commands(self,job_id)

    def prepare_cli(self,job_id,*,policy,profile=None,command_id=None):
        """Review D.4H status or one exact local or published command. No launch."""
        from .cli_execution import prepare
        return prepare(self,job_id,policy,profile,command_id)

    def run_cli(self,plan_raw):
        """Explicit execution only. Requires fresh local terminal consent."""
        from .cli_execution import run
        return run(self,plan_raw)

    def cli_status(self,run_id):
        """Historical metadata only. Never return unverified module output."""
        from .cli_execution import status
        return status(self,run_id)

    def reconcile_cli(self,run_id):
        """Resolve an interrupted invocation without PID adoption or replay."""
        from .cli_execution import reconcile
        return reconcile(self,run_id)

    def _bound(self,raw):
        p=policy(raw)
        need(p["prefix_sha256"]==inst.prefix_digest(self.engine.root),"LIFECYCLE_SCOPE_MISMATCH")
        r=self.engine.receipt(*key(p))
        need(r["local_installation_state"]=="ready" and r["binary_sha256"] is not None
             and digest(encode_proposal(r))==p["receipt_sha256"],"LIFECYCLE_RECEIPT_MISMATCH")
        return p

    def enable(self,raw,*,confirm):
        self._owner()
        need(confirm==confirmation("ENABLE",raw),"LIFECYCLE_CONFIRMATION_REQUIRED")
        with self.journal._coordinator(),inst.writer_lock(self.engine.root),self.journal._db(True) as db:
            p=self._bound(raw)
            need(p["allow_enable"],"LIFECYCLE_ENABLE_DENIED")
            enabled,runs,seq=self._audit(db)
            need(seq+3<=LIMIT and not any(x["kind"] in ACTIVE for x in runs.values()),"LIFECYCLE_BUSY_OR_LIMIT")
            self._append(db,seq,"ENABLE",raw)
        return self.status(*key(p))

    def disable(self,raw,*,confirm):
        self._owner()
        p=policy(raw)
        need(confirm==confirmation("DISABLE",raw),"LIFECYCLE_CONFIRMATION_REQUIRED")
        with self.journal._coordinator(),self.journal._db(True) as db:
            enabled,runs,seq=self._audit(db)
            need(enabled.get(key(p))==raw,"LIFECYCLE_CONFIG_MISMATCH")
            need(not any(x["kind"] in ACTIVE for x in runs.values()),"LIFECYCLE_RECOVERY_OR_STOP_REQUIRED")
            self._append(db,seq,"DISABLE",raw)
        return self.status(*key(p))

    def start(self,raw,*,adapter,confirm):
        """Explicit supervised start using separately reviewed trusted adapter."""
        self._owner()
        need(confirm==confirmation("START",raw),"LIFECYCLE_CONFIRMATION_REQUIRED")
        need(isinstance(adapter,PassiveAdapter) and callable(adapter.launch) and callable(adapter.probe),
             "PASSIVE_ADAPTER_REQUIRED")
        need(hasattr(os,"pidfd_open") and hasattr(signal,"pidfd_send_signal"),"PIDFD_REQUIRED")
        with self.journal._coordinator(),inst.writer_lock(self.engine.root):
            with self.journal._db(True) as db:
                p=self._bound(raw)
                enabled,runs,seq=self._audit(db)
                need(enabled.get(key(p))==raw and p["allow_start"] and p["adapter_id"]==adapter.adapter_id,
                     "LIFECYCLE_START_DENIED")
                need(self._child is None and not any(x["kind"] in ACTIVE for x in runs.values()),
                     "LIFECYCLE_RECOVERY_OR_STOP_REQUIRED")
                need(seq+4<=LIMIT,"LIFECYCLE_LIMIT")
                rid=uuid.uuid4().hex
                self._append(db,seq,"INTENT",raw,rid)
            # If process dies here or the callback fails, persistent INTENT
            # blocks further starts. Never infer there is no child.
            child=adapter.launch()
            need(isinstance(child,subprocess.Popen),"PASSIVE_DIRECT_CHILD_REQUIRED")
            self._child=child;self._run=(key(p),rid,raw);self._adapter=adapter
            self._pidfd=os.pidfd_open(child.pid)
            with self.journal._db(True) as db:
                _,_,seq=self._audit(db)
                self._append(db,seq,"STARTED",raw,rid)
        return self.status(*key(p))

    def _observe_exit_locked(self):
        """Only this supervisor's own child handle, never a stored numeric PID."""
        if self._child is None:return False
        rc=self._child.poll()
        if rc is None:return False
        k,rid,raw=self._run
        with self.journal._db(True) as db:
            _,runs,seq=self._audit(db)
            e=runs.get(k)
            need(e is not None and e["kind"] in ("STARTED","STOP_REQUESTED") and e["run_id"]==rid,"LIFECYCLE_RECOVERY_REQUIRED")
            outcome=("EXITED_STOPPED" if e["kind"]=="STOP_REQUESTED" and rc in (0,-signal.SIGTERM)
                     else "EXITED_OK" if e["kind"]=="STARTED" and rc==0 else "EXITED_ERROR")
            self._append(db,seq,outcome,raw,rid)
        if self._pidfd is not None:os.close(self._pidfd)
        self._child=self._pidfd=self._run=self._adapter=None
        return True

    def reap(self):
        """Explicitly persist known exit; never restart."""
        self._owner()
        with self.journal._coordinator():return self._observe_exit_locked()

    def stop(self,run_id,*,timeout=5):
        """Only the original direct child; no PID reuse or process-tree claim."""
        self._owner()
        valid_id(run_id)
        need(type(timeout) is int and 1<=timeout<=30,"LIFECYCLE_TIMEOUT_INVALID")
        with self.journal._coordinator():
            need(self._child is not None and self._run[1]==run_id and self._pidfd is not None,
                 "LIFECYCLE_OWNED_CHILD_REQUIRED")
            if self._observe_exit_locked():return "EXITED"
            k,rid,raw=self._run
            with self.journal._db(True) as db:
                _,runs,seq=self._audit(db)
                e=runs.get(k)
                need(e is not None and e["run_id"]==rid and e["kind"] in ("STARTED","STOP_REQUESTED"),
                     "LIFECYCLE_RECOVERY_REQUIRED")
                if e["kind"]=="STARTED":self._append(db,seq,"STOP_REQUESTED",raw,rid)
            try:signal.pidfd_send_signal(self._pidfd,signal.SIGTERM)
            except ProcessLookupError:pass
            try:self._child.wait(timeout=timeout)
            except subprocess.TimeoutExpired:return "STOP_NOT_CONFIRMED"
            self._observe_exit_locked()
            return "EXITED"

    def status(self,module_id,module_version,*,probe=False):
        """Separate installed/integrity/config/execution/health observations.

        No cached positive health. Probe only the owned child with explicit
        caller request. A restarted supervisor never adopts a stored PID.
        """
        self._owner()
        if probe:
            # Serialize a positive current probe against cooperative local
            # writes and re-check the installation under the installer lock.
            with self.journal._coordinator(),inst.writer_lock(self.engine.root):
                return self._status(module_id,module_version,probe=True)
        return self._status(module_id,module_version,probe=False)

    def _status(self,module_id,module_version,*,probe):
        k=inst.exact_key(module_id,module_version)
        with self.journal._db() as db:enabled,runs,_=self._audit(db)
        local=self.engine.status(*k)
        state,integrity={"not_installed":("absent","unknown"),"source_only":("source_only","verified_local"),
                         "ready":("present","verified_local"),"tampered":("unknown","mismatch")}[local["state"]]
        config=enabled.get(k)
        activation="disabled";bound=False
        if config is not None:
            try:self._bound(config);activation="enabled";bound=True
            except (ValueError,OSError):activation="unknown"
        run=runs.get(k);execution="unknown";health="unknown";recovery=False;rid=None
        if run is not None:
            rid=run["run_id"]
            if run["kind"] in ACTIVE:
                if self._run is None or self._run[:2]!=(k,rid) or run["kind"] not in ("STARTED","STOP_REQUESTED"):
                    recovery=True
                else:
                    rc=self._child.poll()
                    execution=("stopping" if run["kind"]=="STOP_REQUESTED" else "running") if rc is None else (
                        "stopped" if rc==0 or (run["kind"]=="STOP_REQUESTED" and rc==-signal.SIGTERM) else "failed")
                    if execution=="running" and probe and bound:
                        # Trusted probe result for this observation only.
                        try:
                            h=self._adapter.probe(self._child)
                            if type(h) is str and h in HEALTH and self._child.poll() is None:health=h
                        except Exception:health="unknown"
            else:execution="stopped" if run["kind"] in ("EXITED_OK","EXITED_STOPPED") else "failed"
        axes=checked("LocalStatus",{"compatibility":"unknown","installation":state,
            "integrity":integrity,"activation":activation,"execution":execution,"health":health,
            "binary_sha256":local["binary_sha256"]})
        return {"schema_version":"openrgd.local-lifecycle-status.v0.1-candidate",
                "module_id":module_id,"module_version":module_version,**axes,"run_id":rid,
                "execution_scope":"TRUSTED_PASSIVE_ADAPTER_DIRECT_CHILD","provider_binary_execution_verified":False,
                "recovery_required":recovery,
                "operational_status":"SCOPED_ADAPTER_HEALTHY" if (state,integrity,activation,execution,health)==
                    ("present","verified_local","enabled","running","healthy") else "NOT_ESTABLISHED",
                "auto_start":False,"physical_operation_verified":False,"actuation_enabled":False,
                "grants_authority":False}
