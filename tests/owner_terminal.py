"""Disposable owner terminal shared by isolated wheel conformance tests."""
import os
import select
import subprocess
import time


def terminal(self, args, expected_code, reply, consumer):
    master, slave = os.openpty()
    self.addCleanup(os.close, master)
    self.addCleanup(os.close, slave)
    env = dict(os.environ, PYTHONPATH=consumer, PIP_NO_INDEX="1")
    with subprocess.Popen(args, env=env, cwd=self.root, stdin=slave, stdout=slave, stderr=slave,
                          start_new_session=True) as proc:
        deadline = time.monotonic() + 90
        output = b""
        answered = False
        try:
            while proc.poll() is None:
                self.assertLess(time.monotonic(), deadline, output[-1000:])
                if select.select([master], [], [], 0.1)[0]:
                    output += os.read(master, 8192)
                    if not answered and (response := reply(output)) is not None:
                        os.write(master, response + b"\n")
                        answered = True
            self.assertEqual(proc.returncode, expected_code, output[-1800:])
            self.assertTrue(answered)
        finally:
            if proc.poll() is None:
                proc.kill()
