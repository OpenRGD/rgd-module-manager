"""Candidate preview reader: authenticated snapshot, exact selection only.

Uses byte-exact extracted TUF client and pinned shared Core consumer contract.
The returned view is an as-of review snapshot, not current install eligibility.
"""
from __future__ import annotations
from copy import deepcopy
from catalog_contract import select_preview,verify_preview_artifact
from proposal import digest
from .preview_client import read_authenticated_preview

class PreviewView:
    """Trusted in-process result wrapper; not an authorization or sandbox."""
    def __init__(self,raw,result):
        self._raw=raw
        self._catalog=deepcopy(result)

    @property
    def retained_bytes(self):
        return self._raw

    def catalog(self):
        return {"source":"AUTHENTICATED_CATALOG_PREVIEW",
                "catalog_sha256":digest(self._raw),
                "catalog":deepcopy(self._catalog),"installable":False,
                "auto_install":False,"actuation_enabled":False,"grants_authority":False}

    def select(self,module_id,version):
        return deepcopy(select_preview(self._catalog,module_id,version))

    def verify_artifact(self,module_id,version,raw):
        return verify_preview_artifact(self.select(module_id,version),raw)

def refresh_preview(**kwargs):
    result=read_authenticated_preview(**kwargs)
    return PreviewView(kwargs["catalog_raw"],result)
