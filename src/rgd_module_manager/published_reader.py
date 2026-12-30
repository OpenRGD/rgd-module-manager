"""Offline TUF pair verification. No writer, producer or signing imports."""
from pathlib import Path

from tuf.api.exceptions import RepositoryError
from tuf.api.metadata import Targets
from catalog_contract import AdmissionError, need
from published_release import TARGET, check_pair_successor, validate_pair
from .preview_client import MAX_BYTES, cached, read_authenticated_preview


def read_authenticated_pair(*, raw, catalog_id, ledger_id, cache_dir, metadata_base_url,
                            fetcher, bootstrap, prior):
    """Use one exclusive private cache and one refresh. Retain both bytes on success."""
    need(type(raw) is tuple and len(raw) == 2 and type(raw[1]) is bytes
         and 0 < len(raw[1]) <= MAX_BYTES, "PUBLICATION_INPUT")
    previous = None
    if prior is not None:
        need(type(prior) is tuple and len(prior) == 2, "RETAINED_PAIR_REQUIRED")
        previous = validate_pair(*prior, catalog_id, ledger_id)
    read_authenticated_preview(
        catalog_raw=raw[0], catalog_id=catalog_id, ledger_id=ledger_id,
        cache_dir=cache_dir, metadata_base_url=metadata_base_url, fetcher=fetcher,
        bootstrap=bootstrap, prior_raw=None if prior is None else prior[0])
    try:
        top = cached(Path(cache_dir), "targets", Targets)
        target = top.targets.get(TARGET)
        need(target is not None and "sha256" in target.hashes, "DIRECT_PUBLICATION_TARGET_REQUIRED")
        target.verify_length_and_hashes(raw[1])
    except AdmissionError:
        raise
    except (RepositoryError, OSError, ValueError, TypeError, KeyError) as exc:
        raise AdmissionError("PUBLICATION_TARGET_REJECTED") from exc
    pair = validate_pair(*raw, catalog_id, ledger_id)
    return pair if previous is None else check_pair_successor(previous, pair)
