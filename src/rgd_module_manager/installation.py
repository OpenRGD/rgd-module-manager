"""Manager installation engine, private Linux roots only.

The legacy and journal-only, published wheel profiles use distinct inputs.
Neither an advisory lock nor a local installation grants runtime authority.
"""
from __future__ import annotations

import ctypes
import datetime
import errno
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
from uuid import uuid4
from contextlib import contextmanager

from proposal import parse, digest, encode_proposal, ProposalError
from . import native_legacy as native

POLICY="openrgd.legacy-install-policy.v0.1-candidate"
REQUEST="openrgd.legacy-install-request.v0.1-candidate"
PLAN="openrgd.legacy-install-plan.v0.1-candidate"
RECEIPT="openrgd.legacy-install-receipt.v0.1-candidate"
WHEEL_PLAN="openrgd.isolated-wheel-plan.v0.1-candidate"
PROFILED_WHEEL_PLAN="openrgd.isolated-wheel-plan.v0.2-candidate"
APPLICATION_WHEEL_PLAN="openrgd.application-wheel-plan.v0.1-candidate"
CLI_WHEEL_PLANS=(WHEEL_PLAN,PROFILED_WHEEL_PLAN)
WHEEL_PLANS=(*CLI_WHEEL_PLANS,APPLICATION_WHEEL_PLAN)
WHEEL_MODE="isolated_wheel"
MODES=("source_only","build")
HEX=re.compile(r"sha256:[a-f0-9]{64}")
STAGE_PREFIX=".rgd-manager-stage-"

class InstallError(ValueError):
    """Fixed diagnostic; never an execution permission."""

def require(ok,code):
    if not ok:raise InstallError(code)

def shape(raw,fields,version):
    try:v=parse(raw)
    except ProposalError as e:raise InstallError("INSTALL_INPUT_JSON") from e
    require(type(v) is dict and set(v)==set(fields) and
            v["schema_version"]==version and v["grants_authority"] is False,
            "INSTALL_INPUT_SHAPE")
    return v

def exact_key(mid,version):
    try:native._check_identity(mid,version)
    except native.RegistryError as e:raise InstallError("EXACT_LEGACY_KEY_REQUIRED") from e
    require(len(mid)<=200 and len(version)<=64,"EXACT_LEGACY_KEY_REQUIRED")
    return mid,version

def sha_ok(v):
    return type(v) is str and HEX.fullmatch(v) is not None

def check_interpreter(path, expected, check=require):
    """Shared base ELF pin for the acquisition probe and installed inventory."""
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
            and not info.st_mode & 0o022 and os.access(path, os.X_OK), "CLI_INTERPRETER")
    with path.open("rb") as stream:
        check(stream.read(4) == b"\x7fELF", "CLI_INTERPRETER")
        stream.seek(0)
        actual = sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            actual.update(block)
    check(expected == "sha256:" + actual.hexdigest(), "TARGET_INTERPRETER")


def policy_from_bytes(raw):
    p=shape(raw,("schema_version","prefix_sha256","allowed_releases",
        "allow_build_scripts","grants_authority"),POLICY)
    require(sha_ok(p["prefix_sha256"]) and type(p["allow_build_scripts"]) is bool
            and type(p["allowed_releases"]) is list and len(p["allowed_releases"])<=32,
            "INSTALL_POLICY_SHAPE")
    allowed={}
    for row in p["allowed_releases"]:
        require(type(row) is dict and set(row)=={"module_id","module_version","descriptor_sha256","modes"},
                "INSTALL_POLICY_SHAPE")
        k=exact_key(row["module_id"],row["module_version"])
        modes=row["modes"]
        require(k not in allowed and sha_ok(row["descriptor_sha256"]) and
                type(modes) is list and 0<len(modes)<=2 and
                all(type(m) is str and m in MODES for m in modes) and len(set(modes))==len(modes),
                "INSTALL_POLICY_SHAPE")
        allowed[k]=row
    return p,allowed

def request_from_bytes(raw):
    r=shape(raw,("schema_version","module_id","module_version","mode","grants_authority"),REQUEST)
    exact_key(r["module_id"],r["module_version"])
    require(r["mode"] in MODES,"LEGACY_INSTALL_MODE_REQUIRED")
    return r

def private_dir(path):
    st=path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid()
            and not st.st_mode&0o022,"PRIVATE_INSTALL_DIRECTORY_REQUIRED")

def trusted_prefix(prefix):
    require(os.name=="posix" and native.sys.platform=="linux","LINUX_INSTALL_REQUIRED")
    require(os.geteuid()!=0,"UNPRIVILEGED_INSTALL_REQUIRED")
    p=Path(prefix).expanduser()
    require(p.is_absolute() and ".." not in p.parts,"ABSOLUTE_INSTALL_PREFIX_REQUIRED")
    # Refuse symlinks anywhere in the path. Parent directory stability and
    # ownership are trusted operator assumptions, not a hostile-fs sandbox.
    try:
        for q in (p,*p.parents):
            require(stat.S_ISDIR(q.lstat().st_mode),"UNSAFE_INSTALL_PREFIX")
        private_dir(p)
        require(p!=Path("/"),"PRIVATE_INSTALL_DIRECTORY_REQUIRED")
    except OSError as e:raise InstallError("PRIVATE_INSTALL_DIRECTORY_REQUIRED") from e
    return p

def prefix_digest(prefix):
    return digest(str(trusted_prefix(prefix)).encode("utf-8"))

def exists(path):
    return os.path.lexists(path)

def fsync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def ensure_dir(path):
    if not exists(path):
        path.mkdir(mode=0o700)
        fsync_dir(path.parent)
    private_dir(path)

@contextmanager
def writer_lock(root):
    """All Manager writers using this prefix cooperate; old Registry does not."""
    flags=os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
    fd=None
    try:
        fd=os.open(root/".rgd-manager-install.lock",flags,0o600)
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                and st.st_nlink==1 and not st.st_mode&0o077,"INSTALL_LOCK_UNSAFE")
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as e:raise InstallError("INSTALL_BUSY") from e
        yield
    except OSError as e:raise InstallError("INSTALL_STORAGE_FAILURE") from e
    finally:
        if fd is not None:os.close(fd)

def require_absent(final):
    require(not exists(final),"INSTALL_DESTINATION_EXISTS")

def inspect_parents(root,item,*,create=False):
    modules=root/"modules";parent=modules/item["id"]
    for path in (modules,parent):
        if create:ensure_dir(path)
        elif exists(path):private_dir(path)
    final=parent/item["version"]
    require_absent(final)
    if create and exists(parent):
        require(not any(p.name.startswith(STAGE_PREFIX) for p in parent.iterdir()),
                "INSTALL_RECOVERY_REQUIRED")
    return final

def remove_build_dir(path):
    if exists(path):
        require(stat.S_ISDIR(path.lstat().st_mode),"UNSAFE_BUILD_DIRECTORY")
        shutil.rmtree(path)

def sync_stage(stage,*,interpreter=None):
    # Fsync regular files and directory entries bottom-up. No symlink/special
    # file traversal. Private stable staging root, local filesystem required.
    def fail_walk(error):
        raise error
    for current,dirs,files in os.walk(stage,topdown=False,followlinks=False,onerror=fail_walk):
        path=Path(current)
        for name in dirs:
            require(stat.S_ISDIR((path/name).lstat().st_mode),"UNSAFE_STAGE_ENTRY")
        for name in files:
            f=path/name
            if interpreter is not None and f==stage/"env/bin/python":
                require(os.readlink(f)==str(interpreter),"UNSAFE_STAGE_ENTRY")
                continue  # Sync the link via its directory. Never follow it here.
            require(stat.S_ISREG(f.lstat().st_mode),"UNSAFE_STAGE_ENTRY")
            fd=os.open(f,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            try:os.fsync(fd)
            finally:os.close(fd)
        fsync_dir(path)

def publish_noreplace(stage,final):
    """Linux atomic same-filesystem rename without overwriting ANY destination."""
    libc=ctypes.CDLL(None,use_errno=True)
    rename=getattr(libc,"renameat2",None)
    require(rename is not None,"ATOMIC_NOREPLACE_UNAVAILABLE")
    rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    rename.restype=ctypes.c_int
    if rename(-100,os.fsencode(stage),-100,os.fsencode(final),1)!=0:
        error=ctypes.get_errno()
        if error in (errno.EEXIST,errno.ENOTEMPTY):raise InstallError("INSTALL_DESTINATION_EXISTS")
        if error in (errno.ENOSYS,errno.EINVAL,errno.EOPNOTSUPP):raise InstallError("ATOMIC_NOREPLACE_UNAVAILABLE")
        raise InstallError("INSTALL_COMMIT_FAILED")

def approval_phrase(plan_raw):
    try:p=parse(plan_raw)
    except ProposalError as e:raise InstallError("INSTALL_PLAN_INVALID") from e
    require(type(p) is dict and p.get("schema_version") in (PLAN,*WHEEL_PLANS),"INSTALL_PLAN_INVALID")
    return f'INSTALL {p["module_id"]}@{p["module_version"]} {p["mode"]} {digest(plan_raw)}'

class InstallationEngine:
    """Trusted local adapter. Only the journal can commit the wheel profile."""
    def __init__(self,prefix,*,backend=None,isolated_stage=False):
        self.root=trusted_prefix(prefix)
        self._isolated_stage=isolated_stage
        self._instance=uuid4().hex
        self._wheel_source=None
        if backend is None:
            from rgd_registry import core as backend
        require(backend.CONTRACT_VERSION==native.CONTRACT_VERSION,"LEGACY_CONTRACT_UNSUPPORTED")
        self._backend=backend

    @classmethod
    def for_wheels(cls,prefix,source=None):
        """Pass no source to reopen historical jobs without the Registry or inbox."""
        engine=cls(prefix,backend=native)
        engine._wheel_source=source
        return engine

    def _descriptor(self,mid,version):
        require(self._backend is not native,"LEGACY_BACKEND_REQUIRED")
        exact_key(mid,version)
        try:
            item=self._backend.entry(mid,version)
            self._backend._validate_descriptor(item)
        except (self._backend.RegistryError,OSError,ValueError,TypeError,KeyError) as e:
            raise InstallError("LEGACY_DESCRIPTOR_REJECTED") from e
        require((item["id"],item["version"])==(mid,version),"LEGACY_DESCRIPTOR_REJECTED")
        return item

    def _prepare(self,policy_raw,request_raw):
        root=trusted_prefix(self.root)
        p,allowed=policy_from_bytes(policy_raw)
        r=request_from_bytes(request_raw)
        k=r["module_id"],r["module_version"];mode=r["mode"]
        require(p["prefix_sha256"]==prefix_digest(root),"INSTALL_POLICY_PREFIX_MISMATCH")
        require(k in allowed and mode in allowed[k]["modes"],"INSTALL_POLICY_DENIED")
        require(mode!="build" or p["allow_build_scripts"],"BUILD_SCRIPT_APPROVAL_REQUIRED")
        item=self._descriptor(*k)
        descriptor_sha=digest(encode_proposal(item))
        require(allowed[k]["descriptor_sha256"]==descriptor_sha,"INSTALL_DESCRIPTOR_MISMATCH")
        host=native._host()
        require(mode!="build" or host in item["distribution"]["hosts"],"INSTALL_HOST_UNSUPPORTED")
        final=inspect_parents(root,item)
        plan={"schema_version":PLAN,"module_id":k[0],"module_version":k[1],
              "mode":mode,"registry_contract":native.CONTRACT_VERSION,
              "descriptor_sha256":descriptor_sha,"source_commit":item["source"]["commit_sha"],
              "host_profile":host,"prefix_sha256":p["prefix_sha256"],
              "policy_sha256":digest(policy_raw),"request_sha256":digest(request_raw),
              "build_scripts_may_execute":mode=="build","requires_explicit_approval":True,
              "publisher_verified":False,"publication_committed":False,"grants_authority":False}
        return encode_proposal(plan),item,final

    def prepare(self,*,policy_raw,request_raw):
        """Exact local plan bytes. The wheel profile probes a disposable empty env."""
        if self._wheel_source is not None:
            from .wheel_stage import verified
            with verified(self.root,self._wheel_source,policy_raw,request_raw) as bundle:
                return bundle.plan
        try:return self._prepare(policy_raw,request_raw)[0]
        except OSError as e:raise InstallError("INSTALL_STORAGE_FAILURE") from e

    def _stage(self,item,stage,plan_raw,mode):
        src=stage/"source"
        native._fetch_pinned(item,src)
        private_dir(src)
        # Reject symlinks/unsafe files before interpreting metadata or building.
        remove_build_dir(src/".git")
        require(not exists(src/"target"),"PREEXISTING_BUILD_OUTPUT")
        source_sha=native._source_tree_digest(src)
        native._verify_upstream_manifest(src,item)
        binary_sha=None
        binary=item["distribution"]["binary"]
        if mode=="build":
            # EXACT reviewed legacy Cargo command, not a producer command.
            # Build scripts and dependencies can execute; only trusted source
            # and isolated nonroot build environment are supported.
            native._run(["cargo","build","--release","--locked","--bin",binary],cwd=src)
            for folder in (src/"target",src/"target"/"release"):
                require(stat.S_ISDIR(folder.lstat().st_mode),"UNSAFE_BUILD_DIRECTORY")
            output=src/"target"/"release"/binary
            require(stat.S_ISREG(output.lstat().st_mode),"BUILD_OUTPUT_INVALID")
            (stage/"bin").mkdir(mode=0o700)
            copy=stage/"bin"/binary
            shutil.copy2(output,copy)
            copy.chmod(copy.stat().st_mode|0o100)
            binary_sha=native._digest(copy)
            remove_build_dir(src/"target")
        require(native._source_tree_digest(src)==source_sha,"BUILD_MUTATED_SOURCE")
        native._verify_upstream_manifest(src,item)
        state="ready" if mode=="build" else "source_only"
        # Preserve legacy on-disk contract verbatim, with independent sidecars.
        metadata={"registry_contract":native.CONTRACT_VERSION,
            "module_id":item["id"],"version":item["version"],"source_commit":item["source"]["commit_sha"],
            "installed_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "status":state,"binary_sha256":binary_sha,"source_tree_sha256":source_sha}
        (stage/"installed.json").write_text(json.dumps(metadata,indent=2,sort_keys=True)+"\n",encoding="utf-8")
        plan=parse(plan_raw)
        receipt={"schema_version":RECEIPT,"module_id":item["id"],"module_version":item["version"],
                 "mode":mode,"plan_sha256":digest(plan_raw),"descriptor_sha256":plan["descriptor_sha256"],
                 "source_commit":metadata["source_commit"],"source_tree_sha256":source_sha,
                 "binary_sha256":binary_sha,"installed_metadata_sha256":digest((stage/"installed.json").read_bytes()),
                 "local_installation_state":state,"local_installation_committed":True,
                 "publisher_verified":False,"build_provenance_verified":False,"publication_committed":False,
                 "runtime_evaluated":False,"actuation_enabled":False,"grants_authority":False}
        (stage/"manager-plan.json").write_bytes(plan_raw)
        (stage/"manager-receipt.json").write_bytes(encode_proposal(receipt))
        checked=native.inspect_at(item,stage)
        require(checked["status"]==state and checked.get("binary_sha256")==binary_sha,
                "STAGE_VERIFICATION_FAILED")
        sync_stage(stage)
        return receipt

    @contextmanager
    def _staging(self,item):
        """Caller holds writer_lock. Clean only the stage allocated by this call."""
        final=inspect_parents(self.root,item,create=True)
        stage=Path(tempfile.mkdtemp(prefix=STAGE_PREFIX,dir=final.parent))
        try:
            yield stage
            publish_noreplace(stage,final)
            try:fsync_dir(final.parent)
            except OSError as e:raise InstallError("COMMIT_OUTCOME_UNKNOWN_INSPECT") from e
        finally:
            if exists(stage):shutil.rmtree(stage)

    def _apply_wheels(self,job,approval):
        from .wheel_stage import stage_wheels,verified
        with verified(self.root,self._wheel_source,job["policy_raw"],job["request_raw"]) as bundle:
            with writer_lock(self.root):
                require(bundle.plan==job["plan_raw"],"INSTALL_PLAN_CHANGED")
                plan=parse(bundle.plan)
                item=dict(id=plan["module_id"],version=plan["module_version"])
                with self._staging(item) as stage:
                    stage_wheels(stage,bundle)
                    bundle.recheck()
                    approval.check(job["job_id"],bundle.plan)

    def wheel_receipt(self,plan_raw):
        """Read current files against independent journal bytes, without a live review."""
        from .wheel_stage import inspect_install
        return inspect_install(self.root,plan_raw)

    def apply(self,*,plan_raw,policy_raw,request_raw,confirmation):
        """Recompute exact approved plan, then stage and commit once.

        No auto-retry. On post-rename failure inspect the final receipt; a
        process killed before rename leaves an abandoned stage for review.
        """
        expected,_,_=self._prepare(policy_raw,request_raw)
        require(type(plan_raw) is bytes and plan_raw==expected,"INSTALL_PLAN_CHANGED")
        require(confirmation==approval_phrase(expected),"INSTALL_CONFIRMATION_REQUIRED")
        with writer_lock(self.root):
            expected,item,_=self._prepare(policy_raw,request_raw)
            require(expected==plan_raw,"INSTALL_PLAN_CHANGED")
            try:
                with self._staging(item) as stage:
                    mode=parse(plan_raw)["mode"]
                    if self._isolated_stage:
                        from .install_worker import stage_in_process
                        receipt=stage_in_process(stage,plan_raw)
                    else:
                        receipt=self._stage(item,stage,plan_raw,mode)
                    # Re-read selected exact catalog and host before the commit.
                    require(digest(encode_proposal(self._descriptor(item["id"],item["version"])))==
                            receipt["descriptor_sha256"],"INSTALL_DESCRIPTOR_CHANGED")
                    require(native._host()==parse(plan_raw)["host_profile"],"INSTALL_HOST_CHANGED")
                return receipt
            except native.RegistryError as e:
                raise InstallError("LEGACY_STAGE_REJECTED") from e
            except (OSError,ValueError,TypeError,KeyError) as e:
                if isinstance(e,InstallError):raise
                raise InstallError("INSTALL_STAGE_FAILED") from e

    def status(self,module_id,module_version):
        """Local digest status only; redacts executable path."""
        item=self._descriptor(module_id,module_version)
        final=native._install_location(item,self.root)
        for p in (self.root,final.parent.parent,final.parent):
            if exists(p):private_dir(p)
        result=native.inspect_at(item,final)
        if exists(final) and not final.is_dir():result={"status":"tampered"}
        return {"module_id":module_id,"module_version":module_version,
                "state":result["status"],"binary_sha256":result.get("binary_sha256"),
                "runtime_evaluated":False,"grants_authority":False}

    def receipt(self,module_id,module_version):
        """Read durable local sidecars after a successful commit or lost ACK.

        Recheck exact descriptor, layout, source/binary and metadata commitments.
        Legacy installations without sidecars are not reclassified. Sidecars
        are local evidence, not signatures or proof against a privileged writer.
        """
        item=self._descriptor(module_id,module_version)
        final=native._install_location(item,self.root)
        try:
            for p in (self.root,final.parent.parent,final.parent,final):private_dir(p)
            def read(path):
                p=final/path
                st=p.lstat()
                require(stat.S_ISREG(st.st_mode) and st.st_size<=65536,"INSTALL_RECEIPT_INVALID")
                with p.open("rb") as f:raw=f.read(65537)
                require(len(raw)<=65536,"INSTALL_RECEIPT_INVALID")
                return raw
            plan_raw=read("manager-plan.json")
            plan=parse(plan_raw)
            receipt=shape(read("manager-receipt.json"),("schema_version","module_id","module_version","mode",
                "plan_sha256","descriptor_sha256","source_commit","source_tree_sha256","binary_sha256",
                "installed_metadata_sha256","local_installation_state","local_installation_committed",
                "publisher_verified","build_provenance_verified","publication_committed","runtime_evaluated",
                "actuation_enabled","grants_authority"),RECEIPT)
            require(type(plan) is dict and plan.get("schema_version")==PLAN and
                    plan.get("grants_authority") is False,"INSTALL_RECEIPT_INVALID")
            descriptor_sha=digest(encode_proposal(item))
            require((receipt["module_id"],receipt["module_version"])==(module_id,module_version)
                and (plan["module_id"],plan["module_version"])==(module_id,module_version)
                and receipt["plan_sha256"]==digest(plan_raw)
                and receipt["descriptor_sha256"]==plan["descriptor_sha256"]==descriptor_sha
                and receipt["source_commit"]==plan["source_commit"]==item["source"]["commit_sha"]
                and receipt["mode"]==plan["mode"] and plan["mode"] in MODES
                and plan["prefix_sha256"]==prefix_digest(self.root)
                and receipt["local_installation_committed"] is True
                and all(receipt[k] is False for k in ("publisher_verified","build_provenance_verified",
                    "publication_committed","runtime_evaluated","actuation_enabled")),
                "INSTALL_RECEIPT_INVALID")
            metadata_raw=read("installed.json")
            meta=parse(metadata_raw)
            actual=native.inspect_at(item,final)
            state="ready" if plan["mode"]=="build" else "source_only"
            require(receipt["installed_metadata_sha256"]==digest(metadata_raw)
                and receipt["source_tree_sha256"]==meta["source_tree_sha256"]
                and receipt["binary_sha256"]==meta["binary_sha256"]==actual.get("binary_sha256")
                and receipt["local_installation_state"]==meta["status"]==actual["status"]==state,
                "INSTALL_RECEIPT_INVALID")
            return receipt
        except InstallError:raise
        except (native.RegistryError,OSError,ValueError,TypeError,KeyError) as e:
            raise InstallError("INSTALL_RECEIPT_UNAVAILABLE_OR_INVALID") from e
