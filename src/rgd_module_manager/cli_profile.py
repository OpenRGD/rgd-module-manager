"""D.4I passive local command declaration. No code import, discovery or grant."""
import json

from jsonschema import Draft202012Validator
from proposal import REGISTRY, digest, encode_proposal as encode, parse

from . import cli_sandbox as sandbox
from .installation import require
from .operation_contract import NO, SHA, fixed, label, obj

PROFILE = "openrgd.local-cli-runtime-profile.v0.1-candidate"
MAX_PROFILE = 8192
WORD = dict(label(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*"), maxLength=32)
OPTIONS = {"type": "object", "maxProperties": 4, "propertyNames": WORD,
           "additionalProperties": {"oneOf": [WORD, {"type": "integer", "minimum": 0, "maximum": 999999}]}}
LIMITS = {"type": "object", "additionalProperties": False,
          "properties": {k: {"type": "integer", "minimum": low, "maximum": high}
                         for k, (low, high) in sandbox.BOUNDS.items()}}
COMMANDS = {"type": "object", "minProperties": 1, "maxProperties": 16, "propertyNames": WORD,
            "additionalProperties": obj(options=OPTIONS, limits=LIMITS)}
SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "urn:openrgd:local-cli-runtime-profile:v0.1-candidate",
    **obj(schema_version=fixed(PROFILE),
          release={"$ref": "urn:openrgd:module-vocabulary:v0.1-candidate#/$defs/ModuleReleaseKey"},
          artifact_sha256=SHA, sandbox=fixed(sandbox.PROFILE), commands=COMMANDS, grants_authority=NO)
}
VALIDATOR = Draft202012Validator(SCHEMA, registry=REGISTRY)


def schema_bytes():
    return (json.dumps(SCHEMA, indent=2) + "\n").encode()


def declare(*, module_id, module_version, artifact_sha256, commands):
    """Produce deterministic declaration bytes for the one D.4D external entry point."""
    raw = encode(dict(schema_version=PROFILE, release=dict(module_id=module_id, module_version=module_version),
                      artifact_sha256=artifact_sha256, sandbox=sandbox.PROFILE, commands=commands,
                      grants_authority=False))
    inspect(raw)
    return raw


def inspect(raw):
    """Untrusted proposal only. No path, interpreter, shell expansion or caller options."""
    require(type(raw) is bytes and 0 < len(raw) <= MAX_PROFILE, "CLI_PROFILE_SIZE")
    doc = parse(raw)
    require(VALIDATOR.is_valid(doc), "CLI_PROFILE_INVALID")
    commands = {}
    for verb, spec in sorted(doc["commands"].items()):
        argv = [verb]
        for name, value in sorted(spec["options"].items()):
            argv.extend(("--" + name, str(value)))
        commands[verb] = dict(argv=argv, limits=spec["limits"])
    return dict(doc, profile_sha256=digest(raw), commands=commands)


def select(raw, bound, command_id, policy):
    """Require the independently pinned file, command and exact arguments."""
    proposal = inspect(raw)
    require(type(command_id) is str and command_id in proposal["commands"]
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
