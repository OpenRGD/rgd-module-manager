"""Read-only manager-facing TUF catalog preview client.

Only standard TUF client and shared Core wire helpers; no ledger or producer
verification imports. Caller owns trusted root/cache, transport and retained view.
"""
from pathlib import Path
from tuf.api.metadata import Metadata,Root,Targets,Timestamp,Snapshot
from tuf.api.exceptions import RepositoryError,DownloadError
from tuf.ngclient import Updater,UpdaterConfig
from catalog_contract import AdmissionError,validate_catalog,check_successor,need
from proposal import parse

TARGET="catalog/preview-v0.1.json"
MAX_BYTES=65536

def cached(cache,role,kind):
    with (cache/(role+".json")).open("rb") as f:raw=f.read(MAX_BYTES+1)
    need(len(raw)<=MAX_BYTES,"METADATA_SIZE_LIMIT")
    parse(raw)
    m=Metadata.from_bytes(raw)
    need(isinstance(m.signed,kind),"METADATA_TYPE_MISMATCH")
    return m.signed

def read_authenticated_preview(*,catalog_raw,catalog_id,ledger_id,cache_dir,
                               metadata_base_url,fetcher,bootstrap,prior_raw):
    """Verify exact target under current root, then validate retained view.

    Offline reference takes supplied target bytes and a caller-owned TUF
    fetcher. Caller MUST retain last accepted bytes independently and not
    reset cache after errors. No persistent combined cache/view transaction.
    """
    cache=Path(cache_dir)
    need(cache.is_dir() and not cache.is_symlink(),"PRIVATE_CACHE_REQUIRED")
    need(type(catalog_raw) is bytes and 0<len(catalog_raw)<=MAX_BYTES,"CATALOG_BYTES_LIMIT")
    if bootstrap is not None:
        need(not any(cache.iterdir()) and prior_raw is None,"BOOTSTRAP_RESET_FORBIDDEN")
        need(type(bootstrap) is bytes and 0<len(bootstrap)<=MAX_BYTES,"BOOTSTRAP_LIMIT")
        prior=None
    else:
        need((cache/"root.json").is_file() and prior_raw is not None,"RETAINED_VIEW_REQUIRED")
        prior=validate_catalog(prior_raw,catalog_id,ledger_id)
    try:
        if bootstrap is not None:parse(bootstrap)
        updater=Updater(str(cache),metadata_base_url,fetcher=fetcher,bootstrap=bootstrap,
            config=UpdaterConfig(max_root_rotations=16,max_delegations=16,
                root_max_length=MAX_BYTES,timestamp_max_length=MAX_BYTES,
                snapshot_max_length=MAX_BYTES,targets_max_length=MAX_BYTES))
        updater.refresh()
        root=cached(cache,"root",Root)
        top=cached(cache,"targets",Targets)
        snapshot=cached(cache,"snapshot",Snapshot)
        stamp=cached(cache,"timestamp",Timestamp)
        need(root.consistent_snapshot is True,"CONSISTENT_SNAPSHOT_REQUIRED")
        for m in (stamp.snapshot_meta,snapshot.meta.get("targets.json")):
            need(m is not None and m.length is not None and m.hashes is not None
                 and "sha256" in m.hashes,"SNAPSHOT_COMMITMENT_REQUIRED")
        # Never discover through a producer delegation. Registry's direct
        # top-level targets role must authenticate the whole preview.
        target=top.targets.get(TARGET)
        need(target is not None and "sha256" in target.hashes,"DIRECT_CATALOG_TARGET_REQUIRED")
        target.verify_length_and_hashes(catalog_raw)
        result=validate_catalog(catalog_raw,catalog_id,ledger_id)
        if prior is not None:check_successor(prior,result)
        return result
    except AdmissionError:raise
    except (RepositoryError,DownloadError,OSError,ValueError,TypeError,KeyError) as e:
        raise AdmissionError("CATALOG_TRUST_REJECTED") from e
