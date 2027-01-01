"""Owner-only D.4F verification. No source checkout, rebuild or module execution."""
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import packaging
from packaging.version import Version

import cli_distribution as cli
import producer_build as build
from proposal import MAX_METADATA, digest, encode_proposal as encode, parse
import provenance
import target_evidence
import wheel_inspection as wheel

from . import acquisition, artifact_evidence, installation as inst, target_review
from .artifact_evidence import require

DECLARATION = {"manifest.json", "extension.json", "mapping.json", "materials.json", "builder-review.json"}
FORMAT = "openrgd.manager-cli-eligibility.v0.1-candidate"


@dataclass(frozen=True)
class Selection:
    """Trusted local inputs only. Never infer pins or an executable from a release."""
    interpreter: Path
    interpreter_sha256: str
    host_id: str
    policies: list
    extensions: list


def _check_interpreter(path, expected):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
            and not info.st_mode & 0o022 and os.access(path, os.X_OK), "CLI_INTERPRETER")
    with path.open("rb") as stream:
        require(stream.read(4) == b"\x7fELF", "CLI_INTERPRETER")
        stream.seek(0)
        actual = sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            actual.update(block)
    require(expected == "sha256:" + actual.hexdigest(), "TARGET_INTERPRETER")


def _probe(prefix, source, host, selection):
    """Probe the real target, including when the proof verifier runs another Python."""
    target = target_evidence.target(host["python_version"])
    require(host["host_id"] == selection.host_id and host["os"] == "linux"
            and host["architecture"] == "x86_64" and host["supported_wheel_tags"] == ["py3-none-any"],
            "HOST_CONTEXT_MISMATCH")
    exe = selection.interpreter
    require(exe.is_absolute() and exe.resolve(strict=True) == exe
            and not exe.is_relative_to(prefix) and not exe.is_relative_to(source)
            and not any((parent / "pyvenv.cfg").exists() for parent in (exe.parent, exe.parent.parent)),
            "CLI_BASE_INTERPRETER")
    _check_interpreter(exe, selection.interpreter_sha256)
    with tempfile.TemporaryDirectory(dir=prefix, prefix=".cli-probe-") as tmp:
        root = Path(tmp) / "empty"
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": tmp}
        options = dict(check=True, timeout=20, cwd=tmp, env=env,
                       stdin=subprocess.DEVNULL, stderr=subprocess.PIPE)
        subprocess.run([exe, "-IBS", "-m", "venv", "--without-pip", "--symlinks", root],
                       stdout=subprocess.DEVNULL, **options)
        probe = Path(__file__).with_name("_isolated_probe.py").resolve(strict=True)
        args = [root / "bin/python", "-IB", probe, root, exe, Path(packaging.__file__).resolve(strict=True)]
        result = parse(subprocess.run(args, stdout=subprocess.PIPE, **options).stdout)
    _check_interpreter(exe, selection.interpreter_sha256)
    require(result["python"] == host["python_version"] and result["architecture"] == host["architecture"]
            and result["soabi"] == target["soabi"] and result["packaging"] == packaging.__version__ == "25.0",
            "TARGET_HOST")
    libc = result["libc"]
    require(re.fullmatch(r"glibc [0-9]+\.[0-9]+", libc)
            and Version(libc.split()[1]) >= Version(target["glibc_floor"]), "TARGET_LIBC")
    return dict(target=target, observed_libc=libc, interpreter_sha256=selection.interpreter_sha256,
                packaging_version=result["packaging"], empty_environment_verified=True,
                host_identity_attested=False), set(result["tags"])


def _root(admission, files, python):
    raw = artifact_evidence._committed_wheel(admission, files)
    materials = parse(files["materials.json"])
    manifest = parse(files["manifest.json"])
    binding = parse(files["mapping.json"])
    builder = parse(files["builder-review.json"])
    report = parse(files["provenance.json"])
    require(all(manifest[k] == admission[k] for k in
                ("module_id", "module_version", "dependencies", "functional_roles", "display_name"))
            and digest(files["manifest.json"]) == admission["manifest_sha256"]
            and materials["artifact"] == {k: admission["artifact"][k] for k in ("filename", "sha256", "size_bytes")}
            and materials["target"] == target_evidence.target(python), "CLI_RELEASE_SCOPE")

    # The descriptor reference is a logical identifier, never a path to open.
    descriptor, = manifest["extension_descriptors"]
    proposal, mapping = cli.prepare(files["manifest.json"], {descriptor["path"]: files["extension.json"]},
                                    raw, files["materials.json"])
    require(proposal == files["proposal.json"], "CLI_PROPOSAL")
    cli.check_binding(mapping, files["mapping.json"], admission["inspection_sha256"])
    policy = build.policy_from_bytes(files["policy.json"], admission["builder_policy_sha256"],
                                     files["materials.json"])
    statement, payload = provenance.verify_envelope(files["envelope.json"], policy)
    invocation = statement["predicate"]["runDetails"]["metadata"]["invocationId"]
    require(payload == encode(build.statement(files["policy.json"], files["materials.json"], invocation))
            and encode(builder) == files["builder-review.json"]
            and digest(files["builder-review.json"]) == report["builder_review_sha256"]
            and builder["schema_version"] == "openrgd.producer-build-review.v0.3.0-candidate"
            and builder["builder_public_key_sha256"] == digest(bytes.fromhex(policy["builder_public_key"]))
            and builder["builder_id"] == policy["builder_id"] and builder["statement_sha256"] == digest(payload)
            and all(builder[k] == admission[k] for k in ("builder_policy_sha256", "attestation_sha256")),
            "CLI_STATEMENT")

    # Compare the declared on-demand script to the inert wheel, without importing it.
    art = admission["artifact"]
    archive = wheel.read_archive(raw)
    dist = art["filename"].rsplit("-", 3)[0] + ".dist-info/"
    entry = binding["entry_point"]
    expected = f'[console_scripts]\n{entry["name"]} = {entry["target"]}\n'.encode()
    require([n for n in archive if n.endswith("/entry_points.txt")] == [dist + "entry_points.txt"]
            and archive[dist + "entry_points.txt"] == expected
            and entry["target"].split(":")[0].replace(".", "/") + ".py" in archive, "CLI_ENTRY_POINT")
    headers = wheel.read_headers(archive[dist + "METADATA"])
    row = artifact_evidence._assessment(admission, builder, materials["source"], headers, python)
    row["provenance_profile"] = report["schema_version"]
    require(row["declared_python"] == "MATCH", "CLI_PYTHON")
    return row, materials, binding, builder, report


def _release(admission, files, receipt, owner_sha, observed, tags, permitted):
    python = observed["target"]["python"]
    row, materials, binding, builder, report = _root(admission, files, python)
    row["publication_receipt_sha256"] = digest(encode(receipt))
    runtime = files["runtime"]
    root = files[admission["artifact"]["filename"]]
    require(owner_sha == report["owner_policy_sha256"]
            and runtime["release-policy.json"] == target_evidence.release_policy(
                owner_sha, row["admission_sha256"], {python: builder["evidence_sha256"]}), "CLI_POLICY")
    checked = target_review._review(row, receipt, root, owner_sha, runtime, python, tags, permitted, True,
                                    builder_sha=report["builder_review_sha256"])
    publishers = checked.pop("publisher_review")
    require(encode(cli.provenance_report(binding, materials, builder, publishers)) == files["provenance.json"]
            and materials["producer_lock"]["size_bytes"] == len(runtime["origin"]["producer.lock"])
            and materials["target_evidence"]["size_bytes"] == len(runtime["evidence.json"]),
            "CLI_BUILD_REVIEW")
    row.update(checked, entry_point=binding["entry_point"], materials_sha256=binding["materials_sha256"],
               builder_review_sha256=report["builder_review_sha256"], git_tree=materials["git_tree"])
    return row


def assess_set(prefix, source, plan, lock_sha, selected, materials, host, session, receipts, selection):
    """All releases and runtime proofs are checked before the one atomic custody write."""
    require(type(selection) is Selection, "CLI_SELECTION")
    owners = dict(selection.policies)
    permitted = set(selection.extensions)
    require(len(owners) == len(selection.policies) and set(owners) == {
        a["artifact"]["sha256"] for a in selected.values()}, "CLI_POLICY_SCOPE")
    require(len(permitted) == len(selection.extensions), "TARGET_NATIVE_POLICY")
    observed, tags = _probe(prefix, Path(source), host, selection)
    prefix_sha = inst.prefix_digest(prefix)
    rows = []
    for name, admission in selected.items():
        key = admission["module_id"], admission["module_version"]
        row = _release(admission, materials[name], receipts[key], owners[admission["artifact"]["sha256"]],
                       observed, tags, permitted)
        # Advisory only. InstallationEngine must check again under its writer lock.
        inst.inspect_parents(prefix, dict(id=key[0], version=key[1]))
        row["environment_key_sha256"] = digest(encode(dict(
            prefix_sha256=prefix_sha, host_sha256=plan["host_context_sha256"], target=observed, release=row)))
        rows.append(row)
    require(permitted == {sha for r in rows for sha in r["extension_sha256"]}, "TARGET_NATIVE_POLICY")
    count = sum(r["verified_publishers"] for r in rows)
    require(count == sum(r["dependencies"] for r in rows), "PUBLISHER_COUNT")
    report = acquisition._report(plan, lock_sha, host, rows, session, receipts)
    report.update(schema_version=FORMAT, **observed, prefix_sha256=prefix_sha,
                  assessed_install_profile="ISOLATED_ON_DEMAND_CLI", target_evidence_verified=True,
                  target_compatibility_verified=True, package_dependencies_resolved=True, verified_publishers=count,
                  dependency_publishers_verified=count > 0, dependency_build_provenance_verified=False,
                  native_execution_verified=False, activation="HOLD", isolated_plan_eligible=True,
                  reasons=["PREVIEW_LOCK_ONLY", "AUTHORIZED_WHEEL_OPERATION_REQUIRED"])
    if count:
        report["reasons"].append("DEPENDENCY_BUILD_PROVENANCE_UNVERIFIED")
    if permitted:
        report["reasons"].append("NATIVE_EXECUTION_UNVERIFIED")
    require(len(encode(report)) <= MAX_METADATA, "CLI_REPORT_LIMIT")
    return report
