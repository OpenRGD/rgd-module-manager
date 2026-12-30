"""Owner-only inspection of the retained signed pair. Never upgrades a preview."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from catalog_contract import AdmissionError, key
from proposal import encode_proposal
from .catalog import PublishedSession, provision
from .catalog_store import require
from .installation import trusted_prefix


def inspect(*, prefix, config, select=None):
    """Reauthenticate under the catalog lock, with no external bundle or cache fallback."""
    with provision(trusted_prefix(prefix), config) as context:
        session = context["preview_session"]
        require(isinstance(session, PublishedSession))
        discovery = session.discover()
        history = session.receipt_digests()
        entries = []
        for row in discovery["entries"]:
            release = key(row)
            if select is not None and release != tuple(select):
                continue
            try:
                session.select_published(*release)
                available = True
            except AdmissionError as exc:
                if select is not None or str(exc) not in ("RELEASE_NOT_SELECTABLE", "PUBLICATION_REQUIRED"):
                    raise
                available = False
            entries.append(dict(module_id=release[0], module_version=release[1],
                                catalog_state=row["catalog_state"], publication_receipt_sha256=history.get(release),
                                selectable_as_published=available))
        if select is not None and not entries:
            raise AdmissionError("RELEASE_NOT_FOUND")
        require(context["preview_valid"]())
        return dict(schema_version="openrgd.manager-publications.v0.2-candidate",
                    catalog_scope=discovery["catalog_scope"], published_sha256=session.published_sha256,
                    timestamp_sha256=session.timestamp_sha256, entries=entries,
                    installation_eligibility="HOLD", installable=False, grants_authority=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--catalog-config", type=Path, required=True)
    parser.add_argument("--select", nargs=2, metavar=("MODULE_ID", "VERSION"))
    args = parser.parse_args(argv)
    try:
        raw = encode_proposal(inspect(prefix=args.prefix, config=args.catalog_config, select=args.select))
    except Exception:
        print("PUBLICATION_UNAVAILABLE", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(raw)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
