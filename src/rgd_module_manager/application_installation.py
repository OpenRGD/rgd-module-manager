"""Release-specific inputs for the existing wheel stage. No alternate writer or runtime."""
from contextlib import contextmanager
from hashlib import sha256
import os

from proposal import MAX_METADATA, digest, encode_proposal as encode, parse

from . import acquisition, application_eligibility as eligibility, application_publication as publication
from . import application_review, installation as inst, installed_dependency, wheel_review as review, wheel_stage
from .installation import require


def _layout(files, site, requirement):
    """Measure the exact site. Pip observations and VCS metadata are not installation evidence."""
    prefix = site + "/"
    installed = {name[len(prefix):]: sha256(raw).hexdigest() for name, raw in files.items()
                 if name.startswith(prefix)}
    sources = installed_dependency._source_files(installed)
    source = requirement["source"]
    inventory = dict(commit=source["git_commit"], version=requirement["version"],
                     url=source["repository_uri"] + ".git", source_files=sources)
    require(len(sources) == requirement["source_count"] and digest(encode(inventory)) == requirement["inventory_sha256"],
            "APPLICATION_INSTALLED_CORE")
    return digest(encode(installed)), inventory


def _payload(source, report, evidence):
    from application_admission import replay

    payload, archives = replay(materials=evidence["materials.json"], materials_sha256=application_review.MATERIALS,
                               lock=evidence["requirements.lock"], wheels=evidence["wheelhouse"],
                               selection_raw=evidence["selection.json"], selection_sha256=application_review.SELECTION)

    def checked(entry):
        require(entry["native"] is None and entry["filename"] in archives, "APPLICATION_PURE_REQUIRED")
        return archives[entry["filename"]]

    files, wheels, site = wheel_stage._assemble(source.interpreter, report["target"],
                                                 payload["dependencies"]["packages"], checked)
    require(len(files) == report["member_count"] + 1 and len(wheels) == report["wheel_count"],
            "APPLICATION_LAYOUT")
    return files, wheels, site


@contextmanager
def application_bundle(root, source, p, inputs, config, *, installed):
    """Only explicit v0.2 owner pins plus separate operation policy can reach this profile."""
    path = source.application_selection
    require(path is not None and not path.is_relative_to(root) and not p["extension_sha256"],
            "APPLICATION_SELECTION_REQUIRED")
    raw = acquisition._input(path)
    require(digest(raw) == p["owner_policy_sha256"], "APPLICATION_OWNER_PIN")
    selection = eligibility._decode_owner(raw, source.interpreter, p["interpreter_sha256"], p["host_id"])
    owner = selection.publication
    require(type(owner) is publication.ReleaseSelection and (owner.module_id, owner.module_version)
            == (p["module_id"], p["module_version"]), "APPLICATION_RELEASE_REQUIRED")
    with acquisition._verified(prefix=root, config=source.config, request=source.request, lock=source.lock,
                               application=selection, commit_guard=True, application_install=True) as checked:
        report, materials, guard = checked
        release = report["publication"]
        require(report["schema_version"] == eligibility.RELEASE_FORMAT and report["release_admission_verified"] is True
                and report["lock_sha256"] == p["lock_sha256"] and release["artifact_sha256"] == p["artifact_sha256"]
                and report["reasons"] == ["TRUSTED_COMPANION_RECEIPT_REQUIRED", "AUTHORIZED_APPLICATION_OPERATION_REQUIRED"]
                and report["pending_alternative_count"] == report["pending_held_document_count"] == 0,
                "APPLICATION_RELEASE_SCOPE")
        if not installed:
            inst.inspect_parents(root, dict(id=owner.module_id, version=owner.module_version))
        evidence, = materials.values()
        files, wheels, site = _payload(source, report, evidence)
        requirement = release["companion_requirement"]
        site_sha, _ = _layout(files, site, requirement)
        # A timestamp-only refresh must not orphan a verified installation.
        # Bind every nonvolatile field, including the root and complete catalog pair.
        stable_config = parse(config)
        stable_report = dict(report, publication=dict(release))
        del stable_config["timestamp_sha256"], stable_report["publication"]["timestamp_sha256"]
        del stable_report["environment_key_sha256"]  # derived from the time-bound report
        decision = parse(evidence["release-policy.json"])["release_decision"]
        plan = encode(dict(schema_version=inst.APPLICATION_WHEEL_PLAN, **review.EFFECTS,
                           policy_sha256=digest(inputs["policy_raw"]), request_sha256=digest(inputs["request_raw"]),
                           config_sha256=digest(config), assessment_sha256=digest(encode(report)),
                           stable_inputs_sha256=digest(encode([stable_config, stable_report])),
                           interpreter_path_sha256=digest(os.fsencode(source.interpreter)),
                           destination=review.destination(p), site=site, wheels=wheels, file_count=len(files),
                           inventory_sha256=wheel_stage._inventory(files), site_inventory_sha256=site_sha,
                           admission_sha256=decision["admission_sha256"], companion_requirement=requirement,
                           requirement_sha256=digest(encode(requirement)), inventory_source_sha256=requirement["inventory_sha256"],
                           companion_policy_sha256=requirement["builder_policy_sha256"],
                           companion_attestation_sha256=requirement["attestation_sha256"],
                           **{k: p[k] for k in (*review.PINS, *review.KEY, "operator_uid", "host_id",
                                               "extension_sha256", "not_before", "expires_at")},
                           **{k: report[k] for k in ("target", "observed_libc", "environment_key_sha256",
                                                     "producer_lock_sha256", "artifact_set_sha256")},
                           **{k: release[k] for k in ("published_sha256", "timestamp_sha256", "companion_wheel_sha256",
                                                      "release_policy_sha256", "release_decision_sha256",
                                                      "publication_receipt_sha256")}))
        require(len(plan) <= MAX_METADATA, "WHEEL_PLAN_LIMIT")

        def recheck():
            require(source.inputs() == inputs and acquisition._input(source.config) == config
                    and acquisition._input(path) == raw, "APPLICATION_INPUT_CHANGED")
            inst.check_interpreter(source.interpreter, p["interpreter_sha256"])
            guard()
            if not installed:
                review.active(p)

        recheck()
        yield wheel_stage._Bundle(plan, files, source.interpreter, recheck)


def current_installation(engine, job):
    """Revalidate both current selection and exact final files before recovery or handoff."""
    raw = job["plan_raw"]
    plan = parse(raw)
    require(plan["schema_version"] == inst.APPLICATION_WHEEL_PLAN, "APPLICATION_JOB_REQUIRED")
    with wheel_stage.verified(engine.root, engine._wheel_source, job["policy_raw"], job["request_raw"],
                              installed=True) as bundle:
        current = parse(bundle.plan)
        volatile = {"timestamp_sha256", "assessment_sha256", "config_sha256", "environment_key_sha256"}
        require(current.keys() == plan.keys() and all(encode(current[k]) == encode(plan[k])
                for k in current.keys() - volatile), "APPLICATION_PLAN_CHANGED")
        receipt, files = wheel_stage.inspect_install(engine.root, raw, measured=True)
        require(files == bundle.files, "APPLICATION_INSTALLED_PAYLOAD")
        site_sha, inventory = _layout(files, plan["site"], plan["companion_requirement"])
        require(site_sha == plan["site_inventory_sha256"], "APPLICATION_SITE_INVENTORY")
        bundle.recheck()
        return receipt, inventory


def handoff(engine, job, event, submit, run):
    """Project a verified journal result. Never write a second receipt store."""
    import application_session

    require(event["state"] == "SUCCEEDED" and submit is not None and run is not None, "APPLICATION_JOB_REQUIRED")
    receipt, inventory = current_installation(engine, job)
    require(encode(receipt) == event["receipt_raw"], "APPLICATION_RECEIPT_CHANGED")
    p = parse(job["plan_raw"])
    raw = encode(dict(schema_version=application_session.RECEIPT, issuer="MANAGER_INSTALLATION_ENGINE",
                      state="SUCCEEDED", activation="HOLD", grants_authority=False, **inventory,
                      job_id=job["job_id"], event_sequence=event["seq"], plan_sha256=job["plan_sha256"],
                      installation_receipt_sha256=digest(event["receipt_raw"]), submit_proof_sha256=digest(submit),
                      run_proof_sha256=digest(run), deployment_lock_sha256=p["lock_sha256"],
                      inventory_sha256=p["inventory_source_sha256"], wheel_sha256=p["companion_wheel_sha256"],
                      builder_policy_sha256=p["companion_policy_sha256"], attestation_sha256=p["companion_attestation_sha256"],
                      **{k: p[k] for k in (*review.KEY, "host_id", "publication_receipt_sha256", "release_decision_sha256",
                                           "requirement_sha256", "prefix_sha256", "environment_key_sha256",
                                           "site_inventory_sha256")}))
    application_session.companion(raw, expected_sha256=digest(raw))
    return raw
