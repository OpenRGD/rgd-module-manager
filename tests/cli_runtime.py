"""D.4H on the published, installed Foundation fixture and disposable containment probes."""
from dataclasses import replace
import fcntl
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from proposal import digest, encode_proposal as encode, parse
from rgd_module_manager import cli_execution as cli, cli_sandbox as box, installation as inst
from rgd_module_manager.jobs import JobError
from rgd_module_manager.lifecycle import Lifecycle
from wheel_install import WheelCase, fixture

# C.1 Foundation, GitHub artifact 18288185978, raw local-status.json including final LF.
EXPECTED = "sha256:cfbaa3e341211abd6732e4f56ea7e28e8edeee3b308e7735bc9536c6bc5e3800"


class RuntimeCase(WheelCase):
    def setUp(self):
        super().setUp()
        args = self.approve()
        self.submit(args)
        result = self.journal.run(self.jid, **args)
        self.assertEqual(result["state"], "SUCCEEDED")
        self.install = self.journal.operation(self.jid)
        self.life = Lifecycle(self.journal)
        self.grant = self.root / "execution.json"
        self.controls = dict(schema_version=cli.POLICY, job_id=self.jid, operator_uid=os.geteuid(),
                             prefix_sha256=inst.prefix_digest(self.prefix), receipt_sha256=result["receipt_sha256"],
                             argv=["status"], expected_stdout_sha256=EXPECTED, not_before=int(time.time()) - 1,
                             expires_at=int(time.time()) + 600, revoked=False, grants_authority=False)
        self.policy_file()

    def policy_file(self, **changes):
        fixture.write(self.grant, encode(dict(self.controls, **changes)))

    def prepare(self):
        return self.life.prepare_cli(self.jid, policy=self.grant)

    def invoke(self, plan):
        with patch.object(cli.wheel_review, "terminal_consent"):
            return self.life.run_cli(plan)

    def process(self, boundary, expected_code, *, command=None):
        args = [sys.executable, "-BO" if sys.flags.optimize else "-B", Path(__file__).with_name("cli_owner.py"),
                self.root, fixture.PYTHON, self.jid, boundary]
        if command is not None:
            args.append(command)
            if self.profile_choice is not None:
                args.append("--published")
        ids = []

        def answer(data):
            hit = re.search(rb"RUN ([a-f0-9]{32}) (sha256:[a-f0-9]{64})\r?\n", data)
            if hit is None:
                return None
            plan = parse(data[:data.rindex(b"}", 0, hit.start()) + 1])
            self.assertEqual(digest(encode(plan)), hit[2].decode())
            self.assertEqual(plan["run_id"], hit[1].decode())
            self.assertEqual(plan["receipt_sha256"], self.install[0]["receipt_sha256"])
            grant = parse(self.grant.read_bytes())
            self.assertEqual(plan["argv"], grant["argv"])
            if command is not None:
                self.assertEqual(plan["command_id"], command)
                self.assertEqual(plan["profile_sha256"], grant["profile_sha256"])
            ids.append(plan["run_id"])
            if boundary == "deny":
                return inst.approval_phrase(self.raw).encode()
            return hit[0].strip()

        self.terminal(args, expected_code, answer)
        return ids[0]


class Runtime(RuntimeCase):
    def test_terminal_scope_separate_consent_and_installed_status(self):
        denied = self.process("deny", 80)
        with self.assertRaises(JobError):
            self.life.cli_status(denied)
        rid = self.process("success", 0)
        fresh = Lifecycle(self.reopen())
        result = fresh.cli_status(rid)
        self.assertEqual(fresh.reconcile_cli(rid), result)
        self.assertEqual(result["result"], dict(outcome="SUCCEEDED", stdout_sha256=EXPECTED, stdout_bytes=463))
        self.assertEqual(result["activation"], "HOLD")
        self.assertFalse(result["auto_retry"] or result["auto_start"] or result["grants_authority"])
        self.assertEqual(self.journal.operation(self.jid), self.install)
        self.assertEqual(self.journal.verify_installation(self.jid), parse(self.install[1]))
        self.assertNotIn(b"local-session", self.journal.path.read_bytes())
        print("FOUNDATION_STATUS_PASS", EXPECTED, "463 bytes UNBOUND provider=false actuation=false", flush=True)

    def test_one_shot_run_and_redacted_unexpected_response(self):
        raw = self.prepare()
        summary, body = self.invoke(raw)
        self.assertEqual(summary["result"]["outcome"], "SUCCEEDED")
        self.assertEqual(body["reference_status"], "NONE")
        self.assertFalse(body["answer_admitted"] or body["physical_identity_verified"])
        with self.assertRaises(JobError):
            self.invoke(raw)
        self.policy_file(expected_stdout_sha256=digest(b"not the approved result"))
        failed, data = self.invoke(self.prepare())
        self.assertIsNone(data)
        self.assertEqual(failed["result"], cli._outcome("OUTPUT_REJECTED"))
        self.assertNotEqual(failed["run_id"], summary["run_id"])

    def test_owner_policy_is_mandatory_and_exact(self):
        with self.assertRaises(inst.InstallError):
            self.life.prepare_cli(self.jid, policy=self.path)
        for edit in (dict(operator_uid=os.geteuid() + 1), dict(job_id="1" * 32),
                     dict(prefix_sha256=digest(b"other")), dict(receipt_sha256=digest(b"other")),
                     dict(expires_at=int(time.time())), dict(revoked=True), dict(allow_network=True),
                     dict(argv=["status", "--alias", "other"]), dict(argv=["knowledge"])):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                self.policy_file(**edit)
                self.prepare()
        self.policy_file()
        with patch.object(box, "WRAPPER", self.root / "absent"), self.assertRaises(inst.InstallError):
            self.prepare()

    def test_mutation_expiration_restart_and_interpreter_substitution(self):
        raw = self.prepare()
        with self.assertRaises(JobError):
            Lifecycle(self.journal).run_cli(raw)
        with self.assertRaises(JobError):
            self.invoke(encode(dict(parse(raw), argv=["profile"])))
        raw = self.prepare()
        with patch.object(cli.time, "time", return_value=parse(raw)["expires_at"]), self.assertRaises(JobError):
            self.invoke(raw)
        raw = self.prepare()
        self.engine._wheel_source = replace(self.inputs, interpreter=self.root / "substitute")
        with self.assertRaises(JobError):
            self.invoke(raw)
        self.engine._wheel_source = self.inputs
        raw = self.prepare()
        extension, = self.final.rglob("*.so")
        extension.write_bytes(b"changed")
        with patch.object(box, "supervise", side_effect=AssertionError("launch")), self.assertRaises(ValueError):
            self.invoke(raw)

    def test_withdrawal_and_revocation_win_over_installation(self):
        raw = self.prepare()
        self.refresh(2)
        with self.assertRaises(ValueError):
            self.invoke(raw)
        self.refresh(3)
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(self.reopen().operation(self.jid), self.install)

    def test_withdrawn_consent_before_payload(self):
        raw = self.prepare()
        record = cli._append

        def revoke(owner, kind, row):
            record(owner, kind, row)
            if kind == "CLI_DISPATCH":
                self.policy_file(revoked=True)

        with patch.object(cli, "_append", revoke):
            summary, data = self.invoke(raw)
        self.assertIsNone(data)
        self.assertEqual(summary["result"]["outcome"], "DISPATCH_DENIED")
        self.assertEqual(self.journal.verify_installation(self.jid), parse(self.install[1]))

    def test_abrupt_manager_exit_before_dispatch_and_lost_outcome(self):
        for where, rc, expected in (("intent", 81, "NOT_DISPATCHED"), ("dispatch", 82, "OUTCOME_UNKNOWN"),
                                    ("lost", 83, "OUTCOME_UNKNOWN")):
            rid = self.process(where, rc)
            fresh = Lifecycle(self.reopen())
            before = fresh.cli_status(rid)
            self.assertIsNone(before["result"])
            with self.assertRaises(JobError):
                self.prepare()
            deadline = time.monotonic() + 5
            with patch.object(box.subprocess, "Popen", side_effect=AssertionError("replay")):
                while True:
                    try:
                        result = fresh.reconcile_cli(rid)
                        break
                    except JobError as exc:
                        if str(exc) != "JOB_BUSY" or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.02)
            self.assertEqual(result["result"], cli._outcome(expected))
            self.assertEqual(fresh.reconcile_cli(rid), result)
        shutil.rmtree(self.state.parent)
        self.grant.unlink()
        self.assertEqual(Lifecycle(self.reopen()).cli_status(rid), result)


class Containment(unittest.TestCase):
    """Test-only, direct probes of the actual worker. No producer registration or policy override."""

    def probe(self, code, *, check=lambda: True, dispatch=lambda: None, lease=None, limits=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "probe.py").write_text("def main():\n" + "\n".join("    " + s for s in code.splitlines()))
            with tempfile.TemporaryFile() as temp:
                return box.supervise(fixture.PYTHON, root, dict(name="probe", target="probe:main"),
                                     "3.10.22", temp.fileno() if lease is None else lease, check, dispatch,
                                     argv=("status",), limits=box.profile(limits))

    def test_reduced_kernel_limits_and_output_cap(self):
        # The READY marker is independent of even a two-byte response budget.
        limits = dict(address_space_mib=128, cpu_seconds=1, output_bytes=2)
        code = """
import mmap
try:
    mapping = mmap.mmap(-1, 150 * 1024 * 1024)
except (OSError, MemoryError):
    print("x")
else:
    mapping.close()
    print("y")
"""
        self.assertEqual(self.probe(code), ("EXITED", b"y\n"))
        self.assertEqual(self.probe(code, limits=limits), ("EXITED", b"x\n"))
        self.assertEqual(self.probe("print('xx')", limits=limits), ("OUTPUT_LIMIT", None))

    def test_coordinator_survives_owner_descriptor_closure(self):
        with tempfile.NamedTemporaryFile() as path, open(path.name) as owner, open(path.name) as other:
            fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)

            def handoff():
                owner.close()
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

            self.assertEqual(self.probe("return 0", lease=owner.fileno(), dispatch=handoff), ("EXITED", b""))
            deadline = time.monotonic() + 2
            while True:
                try:
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)

    def test_real_kernel_limits_and_mounts(self):
        code = """
import os, socket, sys, mmap
if os.environ or sys.argv != ["probe", "status"] or os.getcwd() != "/":
    return 2
if any(os.path.exists(p) for p in ("/proc", "/dev", "/sys", "/home", "/etc", "/tmp")):
    return 3
for fd in range(3, 64):
    try:
        os.fstat(fd)
    except OSError:
        continue
    return 7
if os.listdir("/runtime/lib/python3.10/site-packages"):
    return 4
for action in (lambda: socket.socket(), lambda: socket.socket(socket.AF_UNIX),
               lambda: os.open("/payload/created", os.O_CREAT | os.O_WRONLY, 0o600),
               lambda: os.open("/worker.py", os.O_RDWR), lambda: os.fork(),
               lambda: os.execv(sys.executable, [sys.executable, "-IS", "-c", "exit(7)"])):
    try:
        action()
    except PermissionError:
        continue
    return 5
try:
    mmap.mmap(-1, 512 * 1024 * 1024)
except (OSError, MemoryError):
    print("contained")
    return 0
return 6
"""
        self.assertEqual(self.probe(code), ("EXITED", b"contained\n"))

    def test_final_policy_read_cannot_release_a_late_worker(self):
        # Advance only the supervisor clock during the last owner check.
        dispatched, gates, delay = [], [], [0]
        clock = SimpleNamespace(monotonic=lambda: time.monotonic() + delay[0])
        drain = box._drain

        def observe(child, *args):
            child.stdin = Mock(wraps=child.stdin)
            gates.append(child.stdin)
            return drain(child, *args)

        def check():
            if dispatched:
                delay[0] = box.TIMEOUT + 1
            return True

        with patch.object(box, "time", clock), patch.object(box, "_drain", observe):
            result = self.probe("return 0", check=check, dispatch=lambda: dispatched.append(True))
        self.assertEqual(dispatched, [True])
        self.assertEqual(result, ("TIMEOUT", None))
        gates[0].write.assert_not_called()

    def test_bounded_streams_exit_and_termination(self):
        for code, expected in (("print('x' * 32768)", "OUTPUT_LIMIT"),
                               ("import sys\nprint('private', file=sys.stderr)", "STDERR"),
                               ("return 9", "EXIT_ERROR")):
            self.assertEqual(self.probe(code), (expected, None))
        wait = "while True:\n    pass"
        self.assertEqual(self.probe(wait, limits={"wall_seconds": 2}), ("TIMEOUT", None))
        start = []
        self.assertEqual(self.probe(wait, dispatch=lambda: start.append(time.monotonic()),
                                    check=lambda: not start or time.monotonic() - start[0] < 0.3),
                         ("REVOKED", None))


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
