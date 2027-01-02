"""D.4I owner admission over the canonical Core CLI declaration."""
from jsonschema import Draft202012Validator
from proposal import encode_proposal as encode
from cli_runtime_profile import MAX_PROFILE, PROFILE, SCHEMA, declare, inspect, schema_bytes

from . import cli_sandbox as sandbox
from .installation import require

__all__ = ["MAX_PROFILE", "PROFILE", "SCHEMA", "declare", "inspect", "schema_bytes", "select"]


def select(raw, bound, command_id, policy):
    """Require the independently pinned file, command and exact arguments."""
    proposal = inspect(raw)
    require(proposal["sandbox"] == sandbox.PROFILE
            and type(command_id) is str and command_id in proposal["commands"]
            and proposal["release"] == {k: bound[k] for k in ("module_id", "module_version")}
            and bound["artifact_sha256"] == proposal["artifact_sha256"]
            and policy["profile_sha256"] == proposal["profile_sha256"]
            and policy["command_id"] == command_id, "CLI_PROFILE_SCOPE")
    command = proposal["commands"][command_id]
    require(policy["argv"] == command["argv"], "CLI_ARGUMENT_SCOPE")
    selection = dict(command_id=command_id, profile_sha256=proposal["profile_sha256"], argv=command["argv"])
    return selection, command["limits"]


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    options = parser.add_mutually_exclusive_group(required=True)
    options.add_argument("--schema", action="store_true", help="print the candidate JSON Schema")
    options.add_argument("--check", action="store_true", help="inspect untrusted profile bytes from stdin")
    if parser.parse_args().schema:
        Draft202012Validator.check_schema(SCHEMA)
        sys.stdout.buffer.write(schema_bytes())
    else:
        try:
            proposal = inspect(sys.stdin.buffer.read(MAX_PROFILE + 1))
        except ValueError:
            parser.error("invalid local CLI profile")
        sys.stdout.buffer.write(encode(proposal))
