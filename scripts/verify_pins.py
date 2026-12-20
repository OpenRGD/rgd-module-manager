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

inputs = {
    "core": ["contracts", "docs/history/extension-architecture/somatic-alignment-review/contracts"],
    "registry_legacy": ["registry", "rgd_registry", "tests"],
    "registry_preview": ["registry", "rgd_registry", "tools", "tests*"],
    "console": ["services/module-agent"],
}
need(set(pins["sources"]) == set(inputs), "UPSTREAM_SET_MISMATCH")
for name, paths in inputs.items():
    checkout = upstream / name
    git = ["git", "-C", str(checkout)]
    actual = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    need(actual == pins["sources"][name]["commit"], "UPSTREAM_PIN_MISMATCH:" + name)
    # A matching HEAD still permits local edits and shadow modules.
    diff = subprocess.run([*git, "diff", "--quiet", "HEAD", "--", *paths])
    need(diff.returncode == 0, "UPSTREAM_MODIFIED_INPUT:" + name)
    extra = subprocess.check_output([*git, "ls-files", "--others", "-z", "--", *paths])
    need(not extra, "UPSTREAM_UNTRACKED_INPUT:" + name)

for row in pins["extracted_files"]+pins["adapted_files"]:
    name,path=row["source"].split(":",1)
    source=(upstream/name/path).read_bytes()
    need(blob(source)==row["git_blob_sha1"],"SOURCE_BLOB_MISMATCH:"+path)
    if row.get("mode")=="BYTE_EXACT":
        need((root/row["target"]).read_bytes()==source,"EXTRACTED_BYTES_MISMATCH:"+path)
print("EXACT_SOURCE_PINS_AND_EXTRACTION_PASS")
