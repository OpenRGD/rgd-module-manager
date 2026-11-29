"""Read-only standalone legacy discovery CLI. No install or provider execution."""
import argparse
import json
from .legacy import LegacyReader,ManagerError

def main(argv=None):
    parser=argparse.ArgumentParser(prog="rgd-module-manager")
    parser.add_argument("--prefix",required=True,help="Explicit existing or isolated local installation root")
    subs=parser.add_subparsers(dest="operation",required=True)
    subs.add_parser("legacy-catalog")
    s=subs.add_parser("legacy-status")
    s.add_argument("module_id");s.add_argument("version")
    args=parser.parse_args(argv)
    try:
        reader=LegacyReader(args.prefix)
        result=reader.catalog() if args.operation=="legacy-catalog" else reader.status(args.module_id,args.version)
    except ManagerError as e:
        print(json.dumps({"error":str(e),"grants_authority":False},sort_keys=True))
        return 2
    print(json.dumps(result,sort_keys=True,ensure_ascii=True,allow_nan=False))
    return 0

if __name__=="__main__":raise SystemExit(main())
