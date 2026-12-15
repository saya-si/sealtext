"""Read one selection from the focused editor for clients missing an IM anchor."""

import os
import re
import time

MAX_BYTES = 128 * 1024


def _selection_bytes(program: str, text: str, length: int) -> bytes:
    # Gecko may pad a surrogate pair with U+FEFF to match DOM offsets.
    # AT-SPI cannot distinguish that padding from an intentional character.
    if program in ("firefox", "firefox-esr") and re.search(
        r"[\U00010000-\U0010ffff]\ufeff", text
    ):
        raise ValueError("Ambiguous Firefox selection")
    data = text.encode("utf-8")
    if not data or len(data) > MAX_BYTES or b"\0" in data:
        raise ValueError("Invalid or oversized selection")
    # Toolkits count either Unicode code points or UTF-16 code units.
    if length not in (len(text), len(text.encode("utf-16-le")) // 2):
        raise ValueError("Incomplete selection")
    return data


def read_selection(program: str) -> tuple[int, str, int, int, bytes]:
    """Take a fresh snapshot so the caller can recheck it before release."""
    import gi

    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    State = Atspi.StateType
    editable = (State.FOCUSED, State.ENABLED, State.EDITABLE)
    if not program or Atspi.init() not in (0, 1):
        raise ValueError("No accessible application")
    Atspi.set_timeout(250, 250)
    deadline = time.monotonic() + 2
    remaining = 4096

    def check_time():
        if time.monotonic() > deadline:
            raise ValueError("Accessibility lookup timed out")

    def children(parent):
        nonlocal remaining
        count = parent.get_child_count()
        if not 0 <= count <= remaining:
            raise ValueError("Invalid or oversized accessibility tree")
        remaining -= count
        for index in range(count):
            check_time()
            child = parent.get_child_at_index(index)
            if child is None:
                raise ValueError("Accessibility tree changed")
            yield child

    def candidates():
        for app in children(Atspi.get_desktop(0)):
            pid = app.get_process_id()
            try:
                executable = os.path.basename(os.readlink(f"/proc/{pid}/exe"))
            except OSError:
                continue
            if program != executable:
                continue
            # Firefox can report a focused entry in a background window.
            for window in children(app):
                if not window.get_state_set().contains(State.ACTIVE):
                    continue
                stack = [window]
                while stack:
                    check_time()
                    node = stack.pop()
                    states = node.get_state_set()
                    if not states.contains(State.SHOWING):
                        continue
                    if all(states.contains(flag) for flag in editable):
                        yield pid, window, node
                    stack.extend(children(node))

    # Unpack exactly one candidate before requesting any field contents.
    ((pid, window, field),) = candidates()
    if field.get_role() not in (Atspi.Role.ENTRY, Atspi.Role.TEXT):
        raise ValueError("Unsupported or protected field")
    if not field.get_text_iface() or field.get_n_selections() != 1:
        raise ValueError("Select exactly one range")
    selection = Atspi.Text.get_selection(field, 0)
    start, end = selection.start_offset, selection.end_offset
    if start < 0 or not 0 < end - start <= MAX_BYTES:
        raise ValueError("Invalid or oversized selection")
    if not (
        window.get_state_set().contains(State.ACTIVE)
        and field.get_state_set().contains(State.FOCUSED)
    ):
        raise ValueError("Focus changed")
    text = Atspi.Text.get_text(field, start, end)
    check_time()
    return pid, field.path, start, end, _selection_bytes(program, text, end - start)
