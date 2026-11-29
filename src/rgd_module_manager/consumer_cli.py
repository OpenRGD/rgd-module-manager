"""Read-only ABI consumer CLI; old legacy CLI remains unchanged."""
import argparse
import json
from pathlib import Path
import sys
import uuid

from proposal import parse,ProposalError
from service_contract import request,validate_response,ABIError,MAX_FRAME
from .transport import call,TransportError

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket",required=True)
    subs=parser.add_subparsers(dest="operation",required=True)
    subs.add_parser("describe")
    d=subs.add_parser("discover");d.add_argument("source_kind",choices=("LEGACY_LOCAL","CATALOG_PREVIEW"))
    d=subs.add_parser("status");d.add_argument("source_kind",choices=("LEGACY_LOCAL","CATALOG_PREVIEW"))
    d.add_argument("module_id");d.add_argument("module_version")
    j=subs.add_parser("jobs");j.add_argument("--after-job-id");j.add_argument("--limit",type=int,default=32)
    j=subs.add_parser("job");j.add_argument("job_id")
    l=subs.add_parser("lifecycle");l.add_argument("module_id");l.add_argument("module_version")
    p=subs.add_parser("plan-preview");p.add_argument("catalog_sha256");p.add_argument("request_file",type=Path)
    a=parser.parse_args(argv)
    methods={"describe":"manager.describe","discover":"discovery.list","status":"discovery.status",
             "jobs":"jobs.list","job":"jobs.get","lifecycle":"lifecycle.status","plan-preview":"planning.preview"}
    try:
        if a.operation=="describe":params={}
        elif a.operation=="discover":params={"source_kind":a.source_kind}
        elif a.operation in ("status","lifecycle"):
            params={"module_id":a.module_id,"module_version":a.module_version}
            if a.operation=="status":params["source_kind"]=a.source_kind
        elif a.operation=="jobs":params={"after_job_id":a.after_job_id,"limit":a.limit}
        elif a.operation=="job":params={"job_id":a.job_id}
        else:
            with a.request_file.open("rb") as f:raw=f.read(MAX_FRAME+1)
            params={"catalog_sha256":a.catalog_sha256,"request":parse(raw)}
        q=request(uuid.uuid4().hex,methods[a.operation],params)
        reply=validate_response(q,call(a.socket,q))
        print(json.dumps(reply,sort_keys=True,ensure_ascii=True,allow_nan=False))
        return 0 if reply["status"]=="OK" else 2
    except (OSError,ABIError,TransportError,ProposalError):
        print('{"error":"SERVICE_CLIENT_REJECTED","grants_authority":false}',file=sys.stderr)
        return 2

if __name__=="__main__":raise SystemExit(main())
