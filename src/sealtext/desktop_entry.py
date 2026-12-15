"""Explicit host desktop identity for XDG portal registration."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from .core import PolicyError

APPLICATION_ID = "si.saya.sealtext"
FILE_NAME = APPLICATION_ID + ".desktop"
_MANAGED_MARKER = "X-Sealtext-Managed=true"


def desktop_entry_text() -> str:
    return "\n".join(
        (
            "[Desktop Entry]",
            "Type=Application",
            "Name=Sealtext",
            "GenericName=Private ciphertext composer",
            "Comment=Compose signed recipient-encrypted text without exposing the draft",
            "Exec=sealtext-compose --copy",
            "Icon=dialog-password",
            "Terminal=false",
            "NoDisplay=true",
            "StartupNotify=true",
            "Categories=Utility;Security;",
            _MANAGED_MARKER,
            "",
        )
    )


def data_home(value: str | os.PathLike[str] | None = None) -> Path:
    if value is not None:
        root = Path(value)
    else:
        configured = os.environ.get("XDG_DATA_HOME")
        root = Path(configured) if configured else Path.home() / ".local" / "share"
    if not root.is_absolute():
        raise PolicyError("XDG data home must be absolute")
    return root


def desktop_entry_path(value: str | os.PathLike[str] | None = None) -> Path:
    return data_home(value) / "applications" / FILE_NAME


def install_desktop_entry(
    *,
    xdg_data_home: str | os.PathLike[str] | None = None,
    replace: bool = False,
) -> Path:
    """Install the portal identity only after an explicit user command."""
    path = desktop_entry_path(xdg_data_home)
    content = desktop_entry_text()
    if path.exists():
        existing = path.read_text(encoding="utf-8")
        if existing == content:
            return path
        if not replace:
            raise PolicyError("desktop entry already exists with different content")
        if _MANAGED_MARKER not in existing:
            raise PolicyError("refusing to replace an unmanaged desktop entry")
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(
        prefix=".sealtext-desktop-",
        dir=path.parent,
        text=True,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    return path


def remove_desktop_entry(
    *, xdg_data_home: str | os.PathLike[str] | None = None
) -> Path:
    """Remove only an entry explicitly marked as managed by Sealtext."""
    path = desktop_entry_path(xdg_data_home)
    if not path.exists():
        return path
    existing = path.read_text(encoding="utf-8")
    if _MANAGED_MARKER not in existing:
        raise PolicyError("refusing to remove an unmanaged desktop entry")
    path.unlink()
    return path
