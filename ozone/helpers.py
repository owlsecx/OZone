from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)$",
    re.I,
)


def clean_domain(value: str) -> str:
    text = (value or "").strip().lower()
    text = re.sub(r"^https?://", "", text)
    text = text.split("/")[0].split("?")[0].split("#")[0]
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    text = text.strip(".")
    if not text.isascii():
        try:
            text = text.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    if _DOMAIN_RE.match(text):
        return text
    return ""


def tool_home() -> Path:
    base = os.environ.get("OZONE_HOME")
    if not base:
        xdg = os.environ.get("XDG_DATA_HOME")
        if xdg:
            base = str(Path(xdg) / "ozone")
        else:
            base = str(Path.home() / ".local" / "share" / "ozone")
    return Path(base)


def default_report_dir() -> str:
    return str(tool_home() / "reports")


def _mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, 0o600)


def _rdata_text(rdata: Any) -> str:
    parts = getattr(rdata, "strings", None)
    if parts:
        text = "".join(
            part.decode("utf-8", "replace") if isinstance(part, bytes)
            else str(part).strip('"') for part in parts)
    else:
        text = str(rdata).strip()
        if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
            text = text[1:-1]
        text = text.replace('" "', "")
    # a record must not be able to control the terminal
    return "".join(ch if ch.isprintable() else "?" for ch in text)

def pause() -> None:
    input(color("\n  [↩] Press Enter to return to menu…", C.YELLOW))

SEP  = color("─" * 66, C.CYAN)
SEP2 = color("═" * 66, C.CYAN)
