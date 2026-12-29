"""Owner-only offline provisioning for the stock read-only Manager service."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
import tempfile

from tuf.api.exceptions import DownloadHTTPError, RepositoryError
from tuf.api.metadata import Metadata, Root, Timestamp, Snapshot, Targets
from tuf.ngclient.fetcher import FetcherInterface

from catalog_contract import AdmissionError
from planning_contract import PlanningError, decode
from proposal import digest, encode_proposal, parse
from . import catalog_store as store, installation as inst
from .catalog_store import CatalogError, require
from .planning import open_planning_session

CONFIG = "openrgd.manager-catalog-config.v0.1-candidate"
BASE = "https://offline.invalid/metadata/"
ROLES = {"root": Root, "timestamp": Timestamp, "snapshot": Snapshot, "targets": Targets}


class OfflineMetadata(FetcherInterface):
    """Fixed root and three top-level roles. No URL-to-path conversion or network."""
    def __init__(self, roles, files):
        self._data = {BASE + "timestamp.json": files["timestamp"]}
        for role in ("snapshot", "targets"):
            self._data[f"{BASE}{roles[role].version}.{role}.json"] = files[role]

    def _fetch(self, url):
        if url not in self._data:
            raise DownloadHTTPError("metadata unavailable", 404)
        return iter((self._data[url],))


def _now():
    return datetime.now(timezone.utc)


class _Validity:
    """Latch expiry or an observed clock regression for this service instance."""
    def __init__(self, expires):
        self.last = _now()
        self.expires = expires
        self.valid = True

    def __call__(self):
        now = _now()
        self.valid = self.valid and self.last <= now < self.expires
        self.last = now
        return self.valid


def _configuration(path, prefix):
    path = Path(path)
    store.private(path.parent)
    config = parse(store.read_file(path))
    require(type(config) is dict and set(config) == {
        "schema_version", "root_sha256", "catalog_sha256", "timestamp_sha256",
        "host", "policy", "grants_authority"})
    require(config["schema_version"] == CONFIG and config["grants_authority"] is False)
    host, policy = (encode_proposal(config[k]) for k in ("host", "policy"))
    h, p = decode("HostContext", host), decode("PlanningPolicy", policy)
    require(h["host_id"] == p["host_id"])
    scope = {"prefix_sha256": inst.prefix_digest(prefix), "root_sha256": config["root_sha256"],
             "host_id": h["host_id"], "catalog_id": p["catalog_id"], "ledger_id": p["ledger_id"]}
    return config, scope, host, policy


def _bundle(path, prior):
    directory = store.private(path)
    names = {role + ".json" for role in store.FILES if role != "root" or prior is None}
    require({p.name for p in islice(directory.iterdir(), len(names) + 1)} == names)
    files = {name[:-5]: store.read_file(directory / name) for name in names}
    if prior is not None:
        files["root"] = prior["root"]
    return files


def _metadata(config, files):
    for name in ("root", "timestamp", "catalog"):
        require(digest(files[name]) == config[name + "_sha256"])
    roles = {}
    for name, kind in ROLES.items():
        parse(files[name])
        signed = Metadata.from_bytes(files[name]).signed
        require(isinstance(signed, kind))
        roles[name] = signed
    return roles


def _verify(cache, files, prior, scope, roles):
    if prior is not None:
        for name in ROLES:
            (cache / (name + ".json")).write_bytes(prior[name])
    session = open_planning_session(
        catalog_raw=files["catalog"], catalog_id=scope["catalog_id"], ledger_id=scope["ledger_id"],
        cache_dir=cache, metadata_base_url=BASE, fetcher=OfflineMetadata(roles, files),
        bootstrap=files["root"] if prior is None else None,
        prior_raw=None if prior is None else prior["catalog"])
    # Updater can reuse local metadata at equal versions. Only the exact
    # offered set may become the durable cache, including on offline restart.
    for name in ROLES:
        require((cache / (name + ".json")).read_bytes() == files[name])
    roles["timestamp"].snapshot_meta.verify_length_and_hashes(files["snapshot"])
    roles["snapshot"].meta["targets.json"].verify_length_and_hashes(files["targets"])
    require(session.retained_bytes == files["catalog"])
    return session


def _admit(prefix, directory, scope, config, bundle, bootstrap, recover):
    if bootstrap:
        require(bundle is not None and not recover and not inst.exists(directory))
        prior = None
        phase, attempt = None, None
    else:
        phase, attempt, prior = store.load(directory, scope)
        require(recover == (phase != "ready") and (not recover or bundle is not None))
    files = prior if bundle is None else _bundle(bundle, prior)
    roles = _metadata(config, files)
    validity = _Validity(min(r.expires for r in roles.values()))
    updating = prior is not None and bundle is not None
    with tempfile.TemporaryDirectory(dir=prefix) as tmp:
        cache = Path(tmp)
        if updating:
            # Write ahead of any TUF progress. A crash requires exact replay
            # from the retained cache, never a new bootstrap or stale read.
            intent = digest(encode_proposal([config, {k: digest(v) for k, v in files.items()}]))
            if phase == "pending":
                require(attempt == intent)
            else:
                store.publish(directory, scope, prior, "pending", intent)
        try:
            session = _verify(cache, files, prior, scope, roles)
        except (AdmissionError, CatalogError, PlanningError, RepositoryError) as error:
            if updating and not isinstance(error.__cause__, OSError):
                # A trusted timestamp or snapshot can advance before a later
                # rejection. Keep those floors together with the last *accepted*
                # catalog. The cache is never a serving fallback.
                advanced = dict(prior)
                for name in ROLES:
                    advanced[name] = (cache / (name + ".json")).read_bytes()
                store.publish(directory, scope, advanced, "blocked")
            raise
        if bootstrap:
            store.initialize(directory, scope, files)
        elif updating:
            store.publish(directory, scope, files, "ready")
        require(validity())
    return session, validity


@contextmanager
def provision(prefix, config_path, *, bundle=None, bootstrap=False, recover=False):
    """Hold the selected catalog scope until the serving context is closed."""
    with store.exclusive(prefix) as directory:
        config, scope, host, policy = _configuration(config_path, prefix)
        session, validity = _admit(prefix, directory, scope, config, bundle, bootstrap, recover)
        yield dict(preview_session=session, host_raw=host, policy_raw=policy, preview_valid=validity)
