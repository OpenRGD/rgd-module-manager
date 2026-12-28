"""Optional offline check of Manager's native read API against PERIPH's frozen data.

Usage: python tests/observe_transport_reads.py /path/to/portable-leaf-vectors-2026-12-01.json
Use the Manager test PYTHONPATH. No imports from PERIPH and no change to its historical observer.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import patch

from rgd_module_manager import transport


VECTORS = "8d3e451db04046f78f832fb538396ee491acfe3819f18bb24e814a7b9531afd7"
UNSUPPORTED = {"IO-05", "IO-07", "IO-09", "IO-30", "IO-31"}  # independent limit / decimal ticks


class Trace:
    def __init__(self, vector):
        self.steps = vector["steps"]
        self.tick = int(vector["request"]["start_ns"])
        self.after = None
        self.attempts = self.confirmed = 0

    def monotonic(self):
        # Expose the post-call sample once, BEFORE advancing to the next pre-call
        # sample. In IO-15 this must make both 110 and 109 visible to the reader.
        if self.after is not None:
            self.tick, self.after = self.after, None
        elif self.attempts < len(self.steps):
            self.tick = int(self.steps[self.attempts]["before_ns"])
        return self.tick / 1_000_000_000

    def settimeout(self, seconds):
        pass

    def recv(self, size):
        self.attempts += 1
        row = self.steps[self.attempts - 1]
        if row["after_ns"] is None:
            raise RuntimeError("unexpected extra read")
        self.after = int(row["after_ns"])
        if row["event"] == "EOF":
            return b""
        if row["event"] == "PROGRESS":
            try:
                data = bytes.fromhex(row["value"])
            except ValueError:
                return row["value"]
            if len(data) <= size:
                self.confirmed += len(data)
            return data
        raise {"TIMEOUT": TimeoutError, "INTERRUPTED": InterruptedError, "ERROR": OSError}[row["event"]]


def observe(vector):
    q = vector["request"]
    if q["operation"] != "READ" or vector["id"] in UNSUPPORTED:
        return "UNSUPPORTED"
    stream = Trace(vector)
    data = None
    with patch.object(transport, "time", stream):
        try:
            data = transport.exact(stream, q["size"], int(q["deadline_ns"]) / 1_000_000_000)
            status = "OK"
        except transport.TransportError as error:
            status = {"FRAME_TRUNCATED": "TRUNCATED", "SOCKET_DEADLINE": "DEADLINE_EXPIRED"}.get(
                str(error), str(error))
        except TimeoutError:
            status = "DEADLINE_EXPIRED"
        except InterruptedError:
            status = "INTERRUPTED"
        except OSError:
            status = "IO_ERROR"
    observed = dict(status=status, confirmed=stream.confirmed, attempts=stream.attempts,
                    data_hex=None if data is None else data.hex())
    if observed != {k: vector["expected"][k] for k in observed}:
        raise RuntimeError((vector["id"], observed))
    return "PASS"


if __name__ == "__main__":
    raw = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != VECTORS:
        raise SystemExit("unreviewed fixture")
    counts = Counter(observe(v) for v in json.loads(raw)["io_vectors"])
    if counts != {"PASS": 18, "UNSUPPORTED": 16}:
        raise SystemExit("unexpected coverage")
    print("Manager typed reads", dict(counts))
