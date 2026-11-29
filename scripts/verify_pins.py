"""Verify the four independent source checkouts and extraction source blob pins."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

def need(ok,code):
    if not ok:raise RuntimeError(code)
root=Path(__file__).resolve().parents[1]
upstream=Path(sys.argv[1]).resolve()
pins=json.loads((root/"UPSTREAM_PINS.json").read_bytes())

def blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

for name,pin in pins["sources"].items():
    checkout=upstream/name
    actual=subprocess.check_output(["git","-C",str(checkout),"rev-parse","HEAD"],text=True).strip()
    need(actual==pin["commit"],"UPSTREAM_PIN_MISMATCH:"+name)

for row in pins["extracted_files"]+pins["adapted_files"]:
    name,path=row["source"].split(":",1)
    source=(upstream/name/path).read_bytes()
    need(blob(source)==row["git_blob_sha1"],"SOURCE_BLOB_MISMATCH:"+path)
    if row.get("mode")=="BYTE_EXACT":
        need((root/row["target"]).read_bytes()==source,"EXTRACTED_BYTES_MISMATCH:"+path)
print("EXACT_SOURCE_PINS_AND_EXTRACTION_PASS")
