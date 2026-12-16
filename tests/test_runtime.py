from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

from sealtext.runtime import TerminationRequested

ROOT = Path(__file__).resolve().parents[1]


class RuntimeTests(unittest.TestCase):
    def test_termination_request_bypasses_ordinary_provider_exceptions(self) -> None:
        self.assertTrue(issubclass(TerminationRequested, BaseException))
        self.assertFalse(issubclass(TerminationRequested, Exception))

    def run_code(self, code: str) -> subprocess.CompletedProcess[bytes]:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        return subprocess.run(
            [sys.executable, "-P", "-c", code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )

    def test_private_session_helper_makes_pid_pgid_and_sid_equal(self) -> None:
        result = self.run_code(
            "import os; from sealtext.runtime import enter_private_session; "
            "enter_private_session(); print(os.getpid(),os.getpgrp(),os.getsid(0))"
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        pid, group, session = map(int, result.stdout.split())
        self.assertEqual((pid, group, session), (pid, pid, pid))

    def test_memory_dump_helper_sets_limits_dumpability_and_filter_to_zero(self) -> None:
        result = self.run_code(
            "import ctypes,pathlib,resource; from sealtext.runtime import disable_core_dumps; "
            "disable_core_dumps(); libc=ctypes.CDLL(None); "
            "print(*resource.getrlimit(resource.RLIMIT_CORE),libc.prctl(3,0,0,0,0),"
            "pathlib.Path('/proc/self/coredump_filter').read_text().strip())"
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stdout.strip(), b"0 0 0 00000000")

    def test_worker_executes_absolute_program_in_private_hardened_session(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory, "probe")
            program.write_text(
                "#!/usr/bin/python3\n"
                "import os,pathlib,resource\n"
                "print(os.getpid(),os.getpgrp(),os.getsid(0),"
                "*resource.getrlimit(resource.RLIMIT_CORE),"
                "pathlib.Path('/proc/self/coredump_filter').read_text().strip())\n"
            )
            program.chmod(0o700)
            env = os.environ.copy()
            env["PYTHONPATH"] = str(ROOT / "src")
            result = subprocess.run(
                [
                    sys.executable,
                    "-P",
                    "-m",
                    "sealtext.worker",
                    "--program",
                    str(program),
                    "--",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        pid, group, session, soft, hard, memory_filter = result.stdout.split()
        self.assertEqual((pid, group, session), (pid, pid, pid))
        self.assertEqual((soft, hard, memory_filter), (b"0", b"0", b"00000000"))

    def test_worker_rejects_relative_external_program(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        result = subprocess.run(
            [
                sys.executable,
                "-P",
                "-m",
                "sealtext.worker",
                "--program",
                "relative-program",
                "--",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
        self.assertEqual(result.returncode, 6)
        self.assertNotIn(b"relative-program", result.stderr)

    def test_zero_memory_filter_survives_exec_even_when_dumpability_resets(self) -> None:
        inner = (
            "import ctypes,pathlib; "
            "print(ctypes.CDLL(None).prctl(3,0,0,0,0),"
            "pathlib.Path('/proc/self/coredump_filter').read_text().strip())"
        )
        result = self.run_code(
            "import subprocess,sys; from sealtext.runtime import disable_core_dumps; "
            "disable_core_dumps(); "
            f"r=subprocess.run([sys.executable,'-c',{inner!r}],capture_output=True); "
            "print(r.stdout.decode().strip())"
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        # Exec may reset dumpability to the host policy (1 here), but the zero
        # memory-map filter is inherited and independently verified.
        dumpable, memory_filter = result.stdout.split()
        self.assertIn(dumpable, {b"0", b"1", b"2"})
        self.assertEqual(memory_filter, b"00000000")



if __name__ == "__main__":
    unittest.main()
