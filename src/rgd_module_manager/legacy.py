"""Read-only adaptation of Console's v0.4A catalog projection.

Source: OpenRGD/rgd-console b331dd32415eeda0d107676920a6dea91170cc4f,
services/module-agent/server.py (MIT). Existing registry remains the trusted
legacy backend; this is not a new implementation of its hashing or installer.
"""
from __future__ import annotations
from copy import deepcopy
from pathlib import Path
import re

MANAGER_CONTRACT="console.module-manager.v0.4a"
REGISTRY_CONTRACT="0.1.0-candidate"
STATES={"not_installed","source_only","ready","tampered"}
ID=re.compile(r"[a-z][a-z0-9]*(?:\.[a-z][a-z0-9-]*)+")
VERSION=re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
DIGEST=re.compile(r"sha256:[a-f0-9]{64}")

class ManagerError(ValueError):
    """Fixed read-only diagnostic, no host paths or upstream error payload."""

def need(ok,code):
    if not ok:raise ManagerError(code)

class LegacyReader:
    """Trusted pinned local v0.1 backend, no authenticated catalog claim."""
    def __init__(self,prefix,*,backend=None):
        if backend is None:
            try:
                from rgd_registry import core as backend
            except ImportError as e:
                raise ManagerError("LEGACY_BACKEND_REQUIRED") from e
        need(backend.CONTRACT_VERSION==REGISTRY_CONTRACT,"LEGACY_CONTRACT_UNSUPPORTED")
        self._backend=backend
        self._prefix=Path(prefix).expanduser().resolve()

    def _descriptors(self):
        try:
            rows=self._backend.catalog()
        except (self._backend.RegistryError,OSError,ValueError,TypeError,KeyError) as e:
            raise ManagerError("LEGACY_CATALOG_UNAVAILABLE") from e
        need(type(rows) is list and len(rows)<=1024,"LEGACY_CATALOG_LIMIT")
        seen=set()
        for d in rows:
            need(type(d) is dict and type(d.get("id")) is str and ID.fullmatch(d["id"])
                 and type(d.get("version")) is str and VERSION.fullmatch(d["version"]),
                 "LEGACY_DESCRIPTOR_IDENTITY")
            k=d["id"],d["version"]
            need(k not in seen,"LEGACY_DUPLICATE_KEY")
            seen.add(k)
        return rows

    def _status(self,d):
        try:
            result=self._backend.status_of(d["id"],version=d["version"],prefix=self._prefix)
        except (self._backend.RegistryError,OSError,ValueError,TypeError,KeyError) as e:
            raise ManagerError("LEGACY_STATUS_UNAVAILABLE") from e
        need(type(result) is dict and result.get("module_id")==d["id"]
             and result.get("version")==d["version"] and result.get("status") in STATES,
             "LEGACY_STATUS_MISMATCH")
        state=result["status"]
        sha=result.get("binary_sha256")
        need((state=="ready" and type(sha) is str and DIGEST.fullmatch(sha))
             or (state!="ready" and sha is None),"LEGACY_STATUS_DIGEST_INVALID")
        # Preserve the Console public projection; never expose binary path.
        return {"state":state,"binary_sha256":sha}

    def catalog(self):
        rows=self._descriptors()
        return {"manager_contract":MANAGER_CONTRACT,"registry_contract":REGISTRY_CONTRACT,
                "source":"OpenRGD/rgd-modules (pinned local distribution)",
                "catalog":[{"descriptor":deepcopy(d),"installation":self._status(d)} for d in rows],
                "auto_install":False,"actuation_enabled":False}

    def status(self,module_id,version):
        need(type(module_id) is str and ID.fullmatch(module_id)
             and type(version) is str and VERSION.fullmatch(version),"EXACT_RELEASE_KEY_REQUIRED")
        for d in self._descriptors():
            if (d["id"],d["version"])==(module_id,version):
                return {"descriptor":deepcopy(d),"installation":self._status(d)}
        raise ManagerError("LEGACY_RELEASE_NOT_FOUND")
