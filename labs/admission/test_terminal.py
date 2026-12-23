"""Independent operator process, exact owner review, consent and uncertain delivery."""
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from fixture import Fixture, provision_terminal
from operation_lab import draft, reference, write
from proposal import digest, encode_proposal, parse
import terminal


class IndependentOperator(unittest.TestCase):
    def setUp(self):
        f = self.f = Fixture()
        self.addCleanup(f.temp.cleanup)
        session = f.session()
        session.__enter__()
        self.addCleanup(session.__exit__, None, None, None)
        self.directory = f.path / "operator"

    def prepare(self, mode="source_only"):
        self.item = self.f.console.prepare(draft(mode))
        self.ref = reference(self.item)
        self.pins = provision_terminal(self.f, self.ref["job_id"])
        self.raw = encode_proposal(self.ref)
        self.confirm = "CONFIRM " + self.ref["review_sha256"]

    def decide(self, *answers):
        prompts = []
        values = iter(answers)

        def reply(prompt):
            prompts.append(prompt)
            return next(values)

        return terminal.decide(self.directory, self.raw, reply), prompts

    def state(self):
        return self.f.console.invoke("install.review", {"job_id": self.ref["job_id"]})["state"]

    def test_strict_reference_before_network(self):
        self.prepare()
        raw = self.raw.strip()
        with patch.object(terminal, "call") as call:
            for bad in [raw[:-1] + b',"job_id":"' + self.ref["job_id"].encode() + b'"}',
                        raw + b"{}", raw + b" " * 513, b"[]", b"{", b"\xff",
                        encode_proposal(dict(self.ref, job_id="../operator")),
                        encode_proposal(dict(self.ref, plan_sha256="A" * 64))] + [
                            encode_proposal(dict(self.ref, **{k: "injected"}))
                            for k in ("uri", "command", "token", "identity", "issuer", "operator", "path")]:
                with self.assertRaises(ValueError):
                    terminal.decide(self.directory, bad, self.fail)
            call.assert_not_called()

    def test_valid_substitution_and_mixed_reference_denied(self):
        self.prepare()
        other = reference(self.f.console.prepare(draft("build")))
        for ref in (other, dict(self.ref, job_id=other["job_id"]),
                    dict(self.ref, plan_sha256=digest(b"wrong"))):
            with self.assertRaises(ValueError):
                terminal.decide(self.directory, encode_proposal(ref), self.fail)
        self.assertEqual(self.state(), "PENDING")

    def test_wrong_owner_scope_or_caps(self):
        self.prepare()
        for key in ("owner_cert", "operator_cert", "prefix", "source", "scope", "grant", "policy",
                    "instance", "target", "modes", "allow_cancel", "grant_expiry"):
            wrong = dict(instance="a" * 32, target="other", modes=["build"], allow_cancel=False,
                         grant_expiry=self.pins["grant_expiry"] - 1).get(key, digest(b"wrong"))
            write(self.directory / "owner.json", dict(self.pins, **{key: wrong}))
            with self.subTest(key=key), self.assertRaises(ValueError):
                terminal.decide(self.directory, self.raw, self.fail)
        self.assertEqual(self.state(), "PENDING")

    def test_no_default_yes_no_submit_and_no_reapproval(self):
        self.prepare()
        for answer in ("", "yes", "CONFIRM", self.confirm.upper(), self.confirm + " "):
            self.assertEqual(self.decide(answer)[0], "LEFT_WITHOUT_APPROVAL")
        self.assertEqual(self.state(), "PENDING")
        result, prompts = self.decide(self.confirm)
        self.assertEqual(result, "OWNER_APPROVED")
        self.assertEqual(len(prompts), 1)
        for key in (*self.item["review"], *self.item["review"]["plan"], "review_sha256"):
            if key != "plan":
                self.assertIn(key + " = ", prompts[0])
        self.assertIn("NOT VERIFIED", prompts[0])
        self.assertEqual(self.decide(), ("OBSERVED_APPROVED", []))
        self.assertEqual(self.f.journal.list(), [])

    def test_build_consent_and_direct_roles(self):
        self.prepare("build")
        f = self.f
        request = dict(**self.ref, confirm_build_scripts=True)
        self.assertEqual(f.console.send("install.approve", request)["error"], "DENIED")
        self.assertEqual(f.operator.send("install.approve", dict(request, confirm_build_scripts=False))["error"],
                         "BUILD_CONSENT")
        for reply in ("", "yes", "build"):
            self.assertEqual(self.decide(self.confirm, reply)[0], "LEFT_WITHOUT_APPROVAL")
        result, prompts = self.decide(self.confirm, "BUILD")
        self.assertEqual(result, "OWNER_APPROVED")
        self.assertIn("build scripts", prompts[0])
        self.assertIn("BUILD", prompts[1])
        for method in ("jobs.submit", "jobs.run"):
            self.assertEqual(f.operator.send(method, self.ref)["error"], "DENIED")
        self.assertEqual(f.journal.list(), [])

    def test_owner_state_changed_during_confirmation(self):
        self.prepare()

        def revoke(prompt):
            self.f.operator.invoke("install.revoke", self.ref)
            return self.confirm

        with self.assertRaisesRegex(ValueError, "REVIEW_CHANGED"):
            terminal.decide(self.directory, self.raw, revoke)
        self.assertEqual(self.state(), "REVOKED")

    def test_local_pin_change_during_confirmation(self):
        self.prepare()

        def swap(prompt):
            write(self.directory / "owner.json", dict(self.pins, port=1024))
            return self.confirm

        with self.assertRaisesRegex(ValueError, "SCOPE_CHANGED"):
            terminal.decide(self.directory, self.raw, swap)
        self.assertEqual(self.state(), "PENDING")

    def test_clock_jump_and_expiry(self):
        self.prepare()
        now = time.time()
        for change in (-5, 5, 301):
            with patch.object(terminal, "time", wraps=time) as clock:
                clock.time.side_effect = [now, now + change]
                clock.monotonic.side_effect = [0, max(0, change) if change == 301 else 0.25]
                with self.assertRaisesRegex(ValueError, "APPROVAL_EXPIRED"):
                    self.decide(self.confirm)
        self.assertEqual(self.state(), "PENDING")

    def test_typed_rejection_is_not_lost_ack(self):
        self.prepare()
        original = terminal.call

        def withdraw(directory, port, raw):
            if parse(raw)["method"] == "install.approve":
                self.f.guard.withdraw()
            return original(directory, port, raw)

        with patch.object(terminal, "call", side_effect=withdraw):
            self.assertEqual(self.decide(self.confirm)[0], "OWNER_DENIED")
        self.assertEqual(self.f.owner.reviews[self.ref["job_id"]].state, "PENDING")

    def test_ambiguous_delivery_observes_only_never_retries(self):
        self.prepare()
        original = terminal.call
        for delivered, expected in ((False, "PENDING"), (True, "APPROVED")):
            calls = []

            def drop(directory, port, raw):
                method = parse(raw)["method"]
                calls.append(method)
                if method == "install.approve":
                    if delivered:
                        original(directory, port, raw)
                    raise OSError("channel closed")
                return original(directory, port, raw)

            with patch.object(terminal, "call", side_effect=drop):
                self.assertEqual(self.decide(self.confirm)[0], "ACK_UNCONFIRMED_OBSERVED_" + expected)
            reads = ["operations.describe", "install.review"]
            self.assertEqual(calls, reads + reads + ["install.approve"] + reads)
        self.assertEqual(self.f.journal.list(), [])

    def test_uncertain_and_owner_unreachable(self):
        self.prepare()
        original = terminal.call
        writes = []

        def lost(directory, port, raw):
            if parse(raw)["method"] == "install.approve":
                writes.append(True)
            if writes:
                raise OSError()
            return original(directory, port, raw)

        with patch.object(terminal, "call", side_effect=lost):
            self.assertEqual(self.decide(self.confirm)[0], "ACK_UNCONFIRMED")
        self.assertEqual(writes, [True])

    def command(self):
        return [sys.executable, "-B", str(Path(terminal.__file__).resolve()), str(self.directory)]

    def test_no_piped_approval(self):
        self.prepare()
        result = subprocess.run(self.command(), input=self.raw + b"\n" + self.confirm.encode() + b"\n",
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(self.state(), "PENDING")

    def test_separate_terminal_process_and_typeahead(self):
        self.prepare("build")
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)

        def read(marker):
            stream = b""
            deadline = time.monotonic() + 15
            while marker not in stream:
                self.assertTrue(select.select([master], [], [], max(0, deadline - time.monotonic()))[0],
                                "operator prompt timeout")
                stream += os.read(master, 8192)
            return stream

        with subprocess.Popen(self.command(), stdin=slave, stdout=slave, stderr=slave) as child:
            try:
                read(b"JSON reference: ")
                os.write(master, self.raw.strip() + b"\n" + self.confirm.encode() + b"\nBUILD\n")
                shown = read(b"or leave blank: ")
                self.assertIn(self.ref["review_sha256"].encode(), shown)
                self.assertNotIn(b"fixture-session", shown)
                self.assertNotIn(b"PRIVATE KEY", shown)
                self.assertEqual(self.state(), "PENDING")
                os.write(master, self.confirm.encode() + b"\n")
                read(b"BUILD to consent: ")
                self.assertEqual(self.state(), "PENDING")
                os.write(master, b"BUILD\n")
                read(b"OWNER_APPROVED")
                self.assertEqual(child.wait(timeout=5), 0)
            finally:
                if child.poll() is None:
                    child.kill()
        self.assertEqual(self.state(), "APPROVED")
        self.assertEqual(self.f.journal.list(), [])


if __name__ == "__main__":
    unittest.main()
