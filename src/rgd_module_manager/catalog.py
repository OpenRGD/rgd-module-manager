"""Owner-only offline provisioning for the stock read-only Manager service."""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
import tempfile

from tuf.api.exceptions import DownloadHTTPError, RepositoryError
from tuf.api.metadata import Metadata, Root, Timestamp, Snapshot, Targets
from tuf.ngclient.fetcher import FetcherInterface

from catalog_contract import AdmissionError, key
from planning_contract import PlanningError, decode
from proposal import digest, encode_proposal, parse
from . import catalog_store as store, installation as inst
from .catalog_store import CatalogError, require
from .planning import PlanningSession, open_planning_session
from .preview import PreviewView

CONFIG = "openrgd.manager-catalog-config.v0.1-candidate"
PAIRED_CONFIG = "openrgd.manager-catalog-config.v0.2-candidate"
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
    require(type(config) is dict and config.get("schema_version") in (CONFIG, PAIRED_CONFIG))
    paired = config["schema_version"] == PAIRED_CONFIG
    fields = {"schema_version", "root_sha256", "catalog_sha256", "timestamp_sha256",
              "host", "policy", "grants_authority"}
    if paired:
        fields.add("published_sha256")
    require(set(config) == fields and config["grants_authority"] is False)
    host, policy = (encode_proposal(config[k]) for k in ("host", "policy"))
    h, p = decode("HostContext", host), decode("PlanningPolicy", policy)
    require(h["host_id"] == p["host_id"])
    scope = {"prefix_sha256": inst.prefix_digest(prefix), "root_sha256": config["root_sha256"],
             "host_id": h["host_id"], "catalog_id": p["catalog_id"], "ledger_id": p["ledger_id"]}
    if paired:
        scope["paired"] = True
    return config, scope, host, policy


def _bundle(path, prior, scope):
    directory = store.private(path)
    names = {role + ".json" for role in store.file_names(scope) if role != "root" or prior is None}
    require({p.name for p in islice(directory.iterdir(), len(names) + 1)} == names)
    files = {name[:-5]: store.read_file(directory / name) for name in names}
    if prior is not None:
        files["root"] = prior["root"]
    return files


def _metadata(config, files):
    pins = ("root", "timestamp", "catalog")
    if config["schema_version"] == PAIRED_CONFIG:
        pins += ("published",)
    for name in pins:
        require(digest(files[name]) == config[name + "_sha256"])
    roles = {}
    for name, kind in ROLES.items():
        parse(files[name])
        signed = Metadata.from_bytes(files[name]).signed
        require(isinstance(signed, kind))
        roles[name] = signed
    return roles


class PublishedSession(PlanningSession):
    """Keep the original advisory planning ABI. Select publications separately."""
    def __init__(self, files, pair, valid):
        super().__init__(PreviewView(files["catalog"], pair[0]))
        self._pair = pair
        self._valid = valid
        self.published_sha256 = digest(files["published"])
        self.timestamp_sha256 = digest(files["timestamp"])

    def select_published(self, module_id, version):
        from published_release import select_published
        require(self._valid())
        result = deepcopy(select_published(self._pair, module_id, version))
        require(self._valid())
        return result

    def receipt_digests(self):
        require(self._valid())
        return {key(row["approval"]): digest(encode_proposal(row))
                for row in self._pair[1]["publications"]}


def _verify(cache, files, prior, scope, roles, validity):
    if prior is not None:
        for name in ROLES:
            (cache / (name + ".json")).write_bytes(prior[name])
    inputs = dict(catalog_id=scope["catalog_id"], ledger_id=scope["ledger_id"],
                  cache_dir=cache, metadata_base_url=BASE, fetcher=OfflineMetadata(roles, files),
                  bootstrap=files["root"] if prior is None else None)
    if scope.get("paired"):
        # The relocated reader does one refresh for both direct targets. Never
        # re-open a second preview session or infer publication from a lock.
        from .published_reader import read_authenticated_pair
        previous = None if prior is None else (prior["catalog"], prior["published"])
        pair = read_authenticated_pair(raw=(files["catalog"], files["published"]),
                                       prior=previous, **inputs)
        session = PublishedSession(files, pair, validity)
    else:
        session = open_planning_session(catalog_raw=files["catalog"], **inputs,
                                        prior_raw=None if prior is None else prior["catalog"])
    # Updater can reuse local metadata at equal versions. Only the exact
    # offered set may become the durable cache, including on offline restart.
    for name in ROLES:
        require((cache / (name + ".json")).read_bytes() == files[name])
    roles["timestamp"].snapshot_meta.verify_length_and_hashes(files["snapshot"])
    roles["snapshot"].meta["targets.json"].verify_length_and_hashes(files["targets"])
    require(session.retained_bytes == files["catalog"])
    return session


def _admit(prefix, directory, scope, config, bundle, bootstrap, recover, adopt_pair):
    if bootstrap:
        require(bundle is not None and not recover and not adopt_pair and not inst.exists(directory))
        prior = None
        phase, attempt = None, None
    elif adopt_pair:
        # A v0.1 owner can attach only the missing target of the *same*
        # accepted snapshot. No new root, version, preview or recovery bypass.
        require(scope.get("paired") and bundle is not None and not recover)
        old_scope = dict(scope)
        del old_scope["paired"]
        phase, attempt, prior = store.load(directory, old_scope)
        require(phase == "ready")
    else:
        phase, attempt, prior = store.load(directory, scope)
        require(recover == (phase != "ready") and (not recover or bundle is not None))
    files = prior if bundle is None else _bundle(bundle, prior, scope)
    if adopt_pair:
        require(all(files[name] == prior[name] for name in store.FILES))
    roles = _metadata(config, files)
    validity = _Validity(min(r.expires for r in roles.values()))
    updating = prior is not None and bundle is not None and not adopt_pair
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
            # First pair on adoption. Re-verify the retained root and exact
            # roles from scratch. No earlier publication history is invented.
            session = _verify(cache, files, None if adopt_pair else prior, scope, roles, validity)
            require(validity())
        except (AdmissionError, CatalogError, PlanningError, RepositoryError) as error:
            if updating and not isinstance(error.__cause__, OSError):
                # A trusted timestamp or snapshot can advance before a later
                # rejection. Keep those floors together with the last *accepted*
                # catalog or complete pair. The cache is never a serving fallback.
                advanced = dict(prior)
                for name in ROLES:
                    advanced[name] = (cache / (name + ".json")).read_bytes()
                store.publish(directory, scope, advanced, "blocked")
            raise
        if bootstrap:
            store.initialize(directory, scope, files)
        elif updating or adopt_pair:
            store.publish(directory, scope, files, "ready")
        require(validity())
    return session, validity


@contextmanager
def provision(prefix, config_path, *, bundle=None, bootstrap=False, recover=False, adopt_pair=False):
    """Hold the selected catalog scope until the serving context is closed."""
    with store.exclusive(prefix) as directory:
        config, scope, host, policy = _configuration(config_path, prefix)
        session, validity = _admit(prefix, directory, scope, config, bundle, bootstrap, recover, adopt_pair)
        try:
            yield dict(preview_session=session, host_raw=host, policy_raw=policy, preview_valid=validity)
        finally:
            if isinstance(session, PublishedSession):
                validity.valid = False
