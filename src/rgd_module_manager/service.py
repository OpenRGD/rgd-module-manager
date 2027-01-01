"""Read-only Manager service dispatch; no provider/installer/lifecycle mutation.

The service owner supplies a trusted engine, existing journal, and optionally
an already authenticated as-of planning session with independent policy/host.
Peer authentication and frame limits belong to the transport.
"""
from __future__ import annotations
import uuid

from proposal import encode_proposal,digest,parse
from service_contract import ABIError,decode,response,METHODS,REQUIRED_METHODS,MAX_FRAME
from planning_contract import PlanningError,decode as decode_planning,validate_lock
from .discovery import discover_legacy,exact_status
from .legacy import LegacyReader,ManagerError
from .installation import InstallationEngine,InstallError,WHEEL_MODE
from .jobs import JobJournal,JobError
from .lifecycle import Lifecycle

class ServiceError(ValueError):pass

class ManagerService:
    def __init__(self,engine,journal,*,lifecycle=None,preview_session=None,host_raw=None,policy_raw=None,
                 preview_valid=None):
        if not isinstance(engine,InstallationEngine) or not isinstance(journal,JobJournal) or journal.engine is not engine:
            raise ServiceError("SERVICE_OWNER_CONTEXT_INVALID")
        if lifecycle is not None and (not isinstance(lifecycle,Lifecycle) or lifecycle.journal is not journal):
            raise ServiceError("SERVICE_OWNER_CONTEXT_INVALID")
        self._engine=engine
        self._journal=journal
        self._life=Lifecycle(journal) if lifecycle is None else lifecycle
        self._legacy=LegacyReader(engine.root,backend=engine._backend)
        self._preview_valid=preview_valid
        self._preview=preview_session
        self._host=host_raw
        self._policy=policy_raw
        self._snapshot=None
        if preview_session is None:
            if host_raw is not None or policy_raw is not None or preview_valid is not None:raise ServiceError("PREVIEW_CONTEXT_INCOMPLETE")
        else:
            from .planning import PlanningSession
            if not isinstance(preview_session,PlanningSession):raise ServiceError("PREVIEW_CONTEXT_INVALID")
            # Owner-provisioned inputs only; never reconstruct trust from a client.
            h=decode_planning("HostContext",host_raw);p=decode_planning("PlanningPolicy",policy_raw)
            d=preview_session.discover();scope=d["catalog_scope"]
            if (h["host_id"]!=p["host_id"] or
                (scope["catalog_id"],scope["ledger_id"])!=(p["catalog_id"],p["ledger_id"])):
                raise ServiceError("PREVIEW_CONTEXT_SCOPE_MISMATCH")
            self._snapshot=d["source_sha256"]
        self.instance_id=uuid.uuid4().hex

    def _describe(self):
        enabled=self._preview is not None
        return {"schema_version":"openrgd.manager-service-description.v0.1-candidate",
                "abi_version":"0.1.0","maturity":"candidate","mode":"READ_ONLY",
                "methods":sorted(METHODS if enabled else REQUIRED_METHODS),
                "discovery_sources":["CATALOG_PREVIEW","LEGACY_LOCAL"] if enabled else ["LEGACY_LOCAL"],
                "preview_snapshot_sha256":self._snapshot,"max_frame_bytes":MAX_FRAME,
                "mutation_supported":False,"auto_retry":False,"grants_authority":False}

    def _discover(self,source):
        if source=="LEGACY_LOCAL":return discover_legacy(self._legacy)
        if self._preview is None:raise ServiceError("SOURCE_UNAVAILABLE")
        d=self._preview.discover()
        if d["source_sha256"]!=self._snapshot:raise ServiceError("CATALOG_CHANGED")
        return d

    def _dispatch(self,q):
        method=q["method"];p=q["params"]
        if method=="manager.describe":return self._describe()
        if method=="discovery.list":return self._discover(p["source_kind"])
        if method=="discovery.status":
            d=self._discover(p["source_kind"])
            try:row=exact_status(d,p["module_id"],p["module_version"])
            except PlanningError as e:
                if str(e)=="DISCOVERY_RELEASE_NOT_FOUND":raise ServiceError("NOT_FOUND") from e
                raise
            return {"source_kind":d["source_kind"],"source_sha256":d["source_sha256"],
                    "catalog_scope":d["catalog_scope"],"entry":row}
        if method=="jobs.list":
            rows=[r for r in self._journal.list()
                  if r["mode"]!=WHEEL_MODE and (p["after_job_id"] is None or r["job_id"]>p["after_job_id"])]
            page=rows[:p["limit"]]
            return {"jobs":page,"next_after_job_id":page[-1]["job_id"] if len(rows)>len(page) else None}
        if method=="jobs.get":
            try:
                row=self._journal.get(p["job_id"])
                if row["mode"]==WHEEL_MODE:raise ServiceError("NOT_FOUND")
                return row
            except JobError as e:
                if str(e)=="JOB_NOT_FOUND":raise ServiceError("NOT_FOUND") from e
                raise
        if method=="lifecycle.status":
            # Only exact legacy keys, no active probe. No inferred stopped/healthy.
            try:exact_status(self._discover("LEGACY_LOCAL"),p["module_id"],p["module_version"])
            except PlanningError as e:
                if str(e)=="DISCOVERY_RELEASE_NOT_FOUND":raise ServiceError("NOT_FOUND") from e
                raise
            return self._life.status(p["module_id"],p["module_version"],probe=False)
        if method=="planning.preview":
            if self._preview is None:raise ServiceError("SOURCE_UNAVAILABLE")
            if p["catalog_sha256"]!=self._snapshot:raise ServiceError("CATALOG_CHANGED")
            try:
                raw=self._preview.plan(host_raw=self._host,policy_raw=self._policy,
                                       request_raw=encode_proposal(p["request"]))
                lock=validate_lock(raw)
            except PlanningError as e:raise ServiceError("PLAN_REJECTED") from e
            if lock["catalog_scope"]["catalog_sha256"]!=self._snapshot:raise ServiceError("CATALOG_CHANGED")
            if raw!=encode_proposal(lock):raise ServiceError("INTERNAL_ERROR")
            return {"lock":lock,"lock_sha256":digest(raw)}
        raise ServiceError("INTERNAL_ERROR")

    def handle(self,raw):
        """Invalid requests raise ABIError before any backend access.

        Valid requests return correlated typed results or fixed errors.
        Do not disclose paths, exceptions, job input bytes or credentials.
        """
        q=decode("Request",raw)
        error=None
        guard=self._preview_valid if (q["method"] in ("manager.describe","planning.preview")
            or q["params"].get("source_kind")=="CATALOG_PREVIEW") else None
        try:
            if guard is not None and not guard():raise ServiceError("SOURCE_UNAVAILABLE")
            result=self._dispatch(q)
            if guard is not None and not guard():raise ServiceError("SOURCE_UNAVAILABLE")
        except ServiceError as e:
            error=str(e) if str(e) in ("NOT_FOUND","SOURCE_UNAVAILABLE","PLAN_REJECTED","CATALOG_CHANGED","INTERNAL_ERROR") else "INTERNAL_ERROR"
        except (PlanningError,ManagerError,InstallError,JobError,OSError):
            error="BACKEND_UNAVAILABLE"
        except Exception:
            error="INTERNAL_ERROR"
        if error is not None:return response(raw,self.instance_id,error=error)
        try:return response(raw,self.instance_id,result=result)
        except ABIError as e:
            return response(raw,self.instance_id,error="RESPONSE_LIMIT" if str(e)=="ABI_FRAME_LIMIT" else "INTERNAL_ERROR")
        except (TypeError,ValueError,UnicodeError):
            return response(raw,self.instance_id,error="INTERNAL_ERROR")

def main(argv=None):
    """Explicit local read-only service; no init, auto-recovery or auto-start."""
    import argparse
    from contextlib import ExitStack
    from .transport import UnixServer,TransportError
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--prefix",required=True)
    parser.add_argument("--socket",required=True)
    parser.add_argument("--catalog-config",help="private owner configuration, reverify retained preview")
    parser.add_argument("--catalog-bundle",help="explicit offline snapshot directory")
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--catalog-bootstrap",action="store_true",help="first enrollment only")
    mode.add_argument("--catalog-adopt-pair",action="store_true",help="attach the signed publication target of the retained preview")
    mode.add_argument("--catalog-recover",action="store_true",help="recover an interrupted or rejected refresh")
    args=parser.parse_args(argv)
    if (args.catalog_bootstrap or args.catalog_recover or args.catalog_adopt_pair) and args.catalog_bundle is None:
        parser.error("catalog bootstrap, adoption and recovery require --catalog-bundle")
    if args.catalog_bundle is not None and args.catalog_config is None:
        parser.error("--catalog-bundle requires --catalog-config")
    try:
        engine=InstallationEngine(args.prefix)
        with ExitStack() as stack:
            journal=JobJournal(engine,read_only=args.catalog_config is not None)
            context={}
            if args.catalog_config is not None:
                try:
                    from .catalog import provision
                    context=stack.enter_context(provision(engine.root,args.catalog_config,
                        bundle=args.catalog_bundle,bootstrap=args.catalog_bootstrap,recover=args.catalog_recover,
                        adopt_pair=args.catalog_adopt_pair))
                except Exception as e:
                    # Optional dependency, local paths and verifier diagnostics stay private.
                    raise ServiceError("CATALOG_UNAVAILABLE") from e
            service=ManagerService(engine,journal,**context)
            with UnixServer(args.socket,service) as server:
                server.serve_forever()
    except KeyboardInterrupt:return 0
    except (ServiceError,InstallError,JobError,TransportError,OSError):
        print("MANAGER_SERVICE_UNAVAILABLE",file=__import__("sys").stderr)
        return 2
    return 0

if __name__=="__main__":raise SystemExit(main())
