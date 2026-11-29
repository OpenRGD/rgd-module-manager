"""Exact, deterministic planning against one authenticated as-of preview.

No downloads, source/build verification, legacy fallback, filesystem mutation,
package installation, activation, or physical authority. Caller owns the
independent policy/host inputs and retained TUF cache/view.
"""
from __future__ import annotations
from heapq import heappush,heappop
from proposal import digest,encode_proposal
from planning_contract import (PlanningError,decode,key,key_record,sorted_keys,
    one_version,canonical_order,catalog_scope,validate_lock,require)
from .discovery import snapshot,discover_preview,exact_status
from .preview import refresh_preview

def _plan(raw,catalog,host_raw,policy_raw,request_raw):
    """Internal pure planning over checked bytes, not a trust boundary."""
    host=decode("HostContext",host_raw)
    policy=decode("PlanningPolicy",policy_raw)
    request=decode("PlanRequest",request_raw)
    require(host["host_id"]==policy["host_id"],"HOST_POLICY_SCOPE_MISMATCH")
    require((catalog["catalog_id"],catalog["ledger_id"])==
            (policy["catalog_id"],policy["ledger_id"]),"CATALOG_POLICY_SCOPE_MISMATCH")
    require(policy["allow_preview_planning"],"PREVIEW_PLANNING_DENIED")
    allow=set(sorted_keys(policy["allowed_releases"]))
    roots=sorted_keys(request["roots"])
    one_version(roots)
    require(len(roots)<=policy["max_modules"],"PLAN_MODULE_LIMIT")
    by_key={key(e["admission"]):e for e in catalog["entries"]}
    graph={};selected={};versions={}
    pending=[];queued=set()
    for k in roots:heappush(pending,k);queued.add(k)
    while pending:
        k=heappop(pending)
        if k in selected:continue
        require(k[0] not in versions or versions[k[0]]==k[1],"MODULE_VERSION_CONFLICT")
        versions[k[0]]=k[1]
        require(len(selected)<policy["max_modules"],"PLAN_MODULE_LIMIT")
        e=by_key.get(k)
        require(e is not None,"DEPENDENCY_RELEASE_MISSING")
        require(e["state"]=="RESERVED_CANDIDATE",
                "RELEASE_WITHDRAWN" if e["state"]=="WITHDRAWN" else "RELEASE_REVOKED")
        require(k in allow,"RELEASE_POLICY_DENIED")
        a=e["admission"];art=a["artifact"]
        # This check is deliberately narrower than host compatibility.
        require(art["artifact_kind"]=="python_wheel" and
                art["platform_profile"]=="py3-none-any" and
                art["media_type"]=="application/zip","ARTIFACT_PROFILE_UNSUPPORTED")
        require(host["python_version"] is not None and
                host["python_version"].split(".")[0]=="3" and
                art["platform_profile"] in host["supported_wheel_tags"],
                "DECLARED_HOST_PROFILE_MISMATCH")
        ds=sorted_keys(a["dependencies"])
        selected[k]=e;graph[k]=ds
        for dep in ds:
            if dep not in queued:heappush(pending,dep);queued.add(dep)
    ordered=canonical_order(graph)
    releases=[]
    for k in ordered:
        e=selected[k];a=e["admission"]
        releases.append({**key_record(k),"admission_sha256":digest(encode_proposal(a)),
            "state_receipt_sha256":e["state_receipt_sha256"],"artifact":a["artifact"],
            "dependencies":[key_record(d) for d in graph[k]],
            "artifact_profile_check":"DECLARED_WHEEL_TAG_MATCH",
            "host_compatibility_verified":False,"artifact_bytes_verified":False,
            "installable":False,"grants_authority":False})
    result={"schema_version":"openrgd.deployment-lock.v0.1-candidate",
        "plan_profile":"EXACT_PREVIEW_GRAPH_V0.1_CANDIDATE",
        "catalog_scope":catalog_scope(raw,catalog),"host_id":host["host_id"],
        "host_context_sha256":digest(host_raw),"planning_policy_sha256":digest(policy_raw),
        "plan_request_sha256":digest(request_raw),
        "roots":[key_record(k) for k in roots],"releases":releases,
        "module_dependency_graph_resolved":True,"package_dependencies_resolved":False,
        "host_compatibility_verified":False,"publication_committed":False,
        "runtime_evaluated":False,"installable":False,"grants_authority":False}
    encoded=encode_proposal(result)
    validate_lock(encoded)
    return encoded

class PlanningSession:
    """Trusted local, as-of session, not a capability or a live revocation check.

    Create through open_planning_session. Retain accepted bytes immediately,
    even if a subsequent plan fails. Refresh anew before revalidating a lock.
    Never use an older session to bypass a failed refresh.
    """
    def __init__(self,view):
        self._view=view
        self._raw,self._catalog=snapshot(view)
    @property
    def retained_bytes(self):return self._raw
    def discover(self):return discover_preview(self._view)
    def status(self,module_id,version):return exact_status(self.discover(),module_id,version)
    def plan(self,*,host_raw,policy_raw,request_raw):
        return _plan(self._raw,self._catalog,host_raw,policy_raw,request_raw)
    def verify_lock(self,lock_raw,*,host_raw,policy_raw,request_raw):
        """Compare exact bytes against a newly computed lock in this session.

        Call on a freshly opened authenticated session, not an older cached
        view. No artifact bytes or install eligibility checked here.
        """
        validate_lock(lock_raw)
        expected=self.plan(host_raw=host_raw,policy_raw=policy_raw,request_raw=request_raw)
        require(expected==lock_raw,"DEPLOYMENT_LOCK_INPUT_MISMATCH")
        return {"lock_sha256":digest(expected),"exact_recomputation_match":True,
                "installable":False,"grants_authority":False}

def open_planning_session(**refresh_inputs):
    return PlanningSession(refresh_preview(**refresh_inputs))
