from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from sealtext.selection_witness import (
    active_top_levels,
    choose_witness_bytes,
    live_selection_candidate,
    one_selection,
)


ROOT = Path(__file__).resolve().parents[1]


def process_running(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text().split()[2]
    except FileNotFoundError:
        return False
    return state not in {"Z", "X"}


class FakeState:
    def __init__(self, *values: str) -> None:
        self.values = set(values)

    def contains(self, value: str) -> bool:
        return value in self.values


class FakeAccessible:
    def __init__(self, children=(), states=()) -> None:
        self.children = list(children)
        self.state = FakeState(*states)

    @property
    def childCount(self) -> int:
        return len(self.children)

    def getChildAtIndex(self, index: int):
        return self.children[index]

    def getState(self) -> FakeState:
        return self.state


class FakeAtspi:
    STATE_ACTIVE = "active"
    STATE_SHOWING = "showing"
    STATE_VISIBLE = "visible"
    STATE_DEFUNCT = "defunct"


class SelectionWitnessTests(unittest.TestCase):
    def test_active_top_levels_ignore_inactive_hidden_and_defunct_windows(self) -> None:
        active = FakeAccessible(states=("active", "showing", "visible"))
        inactive = FakeAccessible(states=("showing", "visible"))
        hidden = FakeAccessible(states=("active", "visible"))
        defunct = FakeAccessible(
            states=("active", "showing", "visible", "defunct")
        )
        desktop = FakeAccessible(
            children=(
                FakeAccessible(children=(active, inactive)),
                FakeAccessible(children=(hidden, defunct)),
            )
        )
        result = active_top_levels(desktop, FakeAtspi, 16)
        self.assertIsNotNone(result)
        roots, visited = result
        self.assertEqual(roots, [active])
        self.assertEqual(visited, 7)

    def test_active_top_level_discovery_fails_closed_on_budget(self) -> None:
        windows = [
            FakeAccessible(states=("active", "showing", "visible"))
            for _ in range(5)
        ]
        desktop = FakeAccessible(children=(FakeAccessible(children=windows),))
        self.assertIsNone(active_top_levels(desktop, FakeAtspi, 4))

    def test_exact_primary_bytes_are_preserved(self) -> None:
        primary = "alpha\nβeta\n".encode()
        self.assertEqual(choose_witness_bytes("alpha\nβeta\n", primary), primary)

    def test_newline_equivalent_but_nonidentical_primary_is_not_used(self) -> None:
        primary = b"alpha\r\nbeta\r\n"
        self.assertEqual(
            choose_witness_bytes("alpha\nbeta\n", primary),
            b"alpha\nbeta\n",
        )

    def test_stale_mismatching_primary_is_not_used(self) -> None:
        self.assertEqual(
            choose_witness_bytes("current selection", b"stale selection"),
            b"current selection",
        )

    def test_two_equal_ranges_remain_ambiguous(self) -> None:
        self.assertEqual(one_selection(["one"]), "one")
        self.assertIsNone(one_selection([]))
        self.assertIsNone(one_selection(["same", "same"]))
        self.assertIsNone(
            one_selection(["apparently unique"], traversal_complete=False)
        )

    def test_live_candidate_requires_active_visible_focus_chain(self) -> None:
        accepted = dict(
            focused=True,
            active_ancestor=True,
            showing=True,
            visible=True,
            defunct=False,
            protected=False,
            password=False,
        )
        self.assertTrue(live_selection_candidate(**accepted))
        for field in ("focused", "active_ancestor", "showing", "visible"):
            with self.subTest(field=field):
                values = accepted.copy()
                values[field] = False
                self.assertFalse(live_selection_candidate(**values))
        for field in ("defunct", "protected", "password"):
            with self.subTest(field=field):
                values = accepted.copy()
                values[field] = True
                self.assertFalse(live_selection_candidate(**values))

    def test_empty_oversized_and_nul_selection_are_refused(self) -> None:
        self.assertIsNone(choose_witness_bytes("", b"stale"))
        self.assertIsNone(choose_witness_bytes("x" * (128 * 1024 + 1), b""))
        self.assertIsNone(choose_witness_bytes("a\x00b", b""))

    def test_termination_drains_separately_sessioned_primary_reader(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pidfile = root / "primary-processes.txt"
            reader = root / "primary-reader"
            reader.write_text(
                f"#!{sys.executable}\n"
                "import os,pathlib,signal,subprocess,sys,time\n"
                "signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
                "child=subprocess.Popen([sys.executable,'-c',"
                "'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(30)'],"
                "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
                f"pathlib.Path({str(pidfile)!r}).write_text(f'{{os.getpid()}} {{child.pid}}')\n"
                "sys.stdout.flush()\n"
                "time.sleep(30)\n"
            )
            reader.chmod(0o700)
            harness = (
                "from sealtext import selection_witness as w\n"
                "w.focused_selection=lambda **_kwargs:'selected'\n"
                f"raise SystemExit(w.main(['--primary-reader',{str(reader)!r},'--timeout','5']))\n"
            )
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(ROOT / "src")
            witness = subprocess.Popen(
                [sys.executable, "-c", harness],
                cwd=ROOT,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                for _ in range(300):
                    if pidfile.exists():
                        break
                    if witness.poll() is not None:
                        break
                    time.sleep(0.01)
                if not pidfile.exists():
                    diagnostics = (
                        witness.stderr.read().decode(errors="replace")
                        if witness.stderr is not None
                        else ""
                    )
                    self.fail(f"primary reader did not start: {diagnostics}")
                reader_pid, child = map(int, pidfile.read_text().split())
                self.assertTrue(process_running(reader_pid))
                os.killpg(witness.pid, signal.SIGTERM)
                self.assertEqual(witness.wait(timeout=3), 130)
                for _ in range(100):
                    if not process_running(reader_pid) and not process_running(child):
                        break
                    time.sleep(0.01)
                self.assertFalse(
                    process_running(reader_pid),
                    "separately-sessioned primary reader survived witness termination",
                )
                self.assertFalse(
                    process_running(child),
                    "primary reader descendant survived witness termination",
                )
            finally:
                if witness.poll() is None:
                    os.killpg(witness.pid, signal.SIGKILL)
                    witness.wait()
                for stream in (witness.stdout, witness.stderr):
                    if stream is not None:
                        stream.close()
                if pidfile.exists():
                    for pid in map(int, pidfile.read_text().split()):
                        if process_running(pid):
                            try:
                                os.kill(pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass


if __name__ == "__main__":
    unittest.main()
