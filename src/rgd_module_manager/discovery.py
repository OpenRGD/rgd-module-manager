"""Common read-only discovery projections, using the exact shared Core contract."""
from proposal import digest,encode_proposal
from planning_contract import (key,key_record,catalog_scope,validate_discovery,
                               checked,PlanningError,require)
from catalog_contract import validate_catalog,AdmissionError

def snapshot(view):
    """Check exact retained bytes against the in-process authenticated view.

    This is a consistency check, not another signature verifier. Only trusted
    local callers may use the view returned by refresh_preview.
    """
    env=view.catalog()
    raw=view.retained_bytes
    require(env["source"]=="AUTHENTICATED_CATALOG_PREVIEW" and
            env["catalog_sha256"]==digest(raw),"PREVIEW_VIEW_MISMATCH")
    c=env["catalog"]
    try:
        actual=validate_catalog(raw,c["catalog_id"],c["ledger_id"])
    except AdmissionError as e:
        raise PlanningError("PREVIEW_VIEW_INVALID") from e
    require(actual==c,"PREVIEW_VIEW_MISMATCH")
    return raw,actual

def local_status(installation="unknown",integrity="unknown",binary_sha256=None):
    return {"compatibility":"unknown","installation":installation,"integrity":integrity,
            "activation":"unknown","execution":"unknown","health":"unknown",
            "binary_sha256":binary_sha256}

def report(kind,source_sha,scope,entries):
    result={"schema_version":"openrgd.module-discovery.v0.1-candidate",
            "source_kind":kind,"catalog_scope":scope,"source_sha256":source_sha,
            "entries":sorted(entries,key=key),"runtime_evaluated":False,
            "installable":False,"grants_authority":False}
    return validate_discovery(encode_proposal(result))

def discover_preview(view):
    raw,c=snapshot(view)
    rows=[]
    for entry in c["entries"]:
        a=entry["admission"]
        rows.append({**key_record(key(a)),"display_name":a["display_name"],
            "catalog_state":entry["state"],"declaration_sha256":digest(encode_proposal(a)),
            "functional_roles":a["functional_roles"],"dependencies":a["dependencies"],
            "artifact":a["artifact"],"local_status":local_status(),
            "installable":False,"grants_authority":False})
    return report("CATALOG_PREVIEW",digest(raw),catalog_scope(raw,c),rows)

def discover_legacy(reader):
    """Adapt the existing trusted local reader, not the preview trust path."""
    from .legacy import LegacyReader
    require(isinstance(reader,LegacyReader),"LEGACY_READER_REQUIRED")
    envelope=reader.catalog()
    rows=[]
    states={"not_installed":("absent","unknown"),
            "source_only":("source_only","verified_local"),
            "ready":("present","verified_local"),
            "tampered":("unknown","mismatch")}
    try:
        for row in envelope["catalog"]:
            d,s=row["descriptor"],row["installation"]
            state,integrity=states[s["state"]]
            rows.append({"module_id":d["id"],"module_version":d["version"],
                "display_name":d["display_name"],"catalog_state":"LEGACY_CANDIDATE",
                "declaration_sha256":digest(encode_proposal(d)),
                "functional_roles":None,"dependencies":None,"artifact":None,
                "local_status":local_status(state,integrity,s["binary_sha256"]),
                "installable":False,"grants_authority":False})
        # Legacy source commitment is to the deterministic local envelope, not
        # original signed registry bytes (there are none in this profile).
        return report("LEGACY_LOCAL",digest(encode_proposal(envelope)),None,rows)
    except (TypeError,KeyError,UnicodeError) as e:
        raise PlanningError("LEGACY_DISCOVERY_INVALID") from e

def exact_status(discovery,module_id,module_version):
    checked("DiscoveryReport",discovery)
    checked("PlanRequest",{"schema_version":"openrgd.module-plan-request.v0.1-candidate",
        "roots":[{"module_id":module_id,"module_version":module_version}],
        "grants_authority":False})
    # Validate the full discovery relationships, not just its JSON shape.
    d=validate_discovery(encode_proposal(discovery))
    for e in d["entries"]:
        if key(e)==(module_id,module_version):return e
    raise PlanningError("DISCOVERY_RELEASE_NOT_FOUND")
