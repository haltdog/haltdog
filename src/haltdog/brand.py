"""Product naming in one place. Rename the product by editing this file only."""

from __future__ import annotations

import os
import shlex
import shutil
import sys
from collections.abc import Mapping
from pathlib import Path

NAME = "Haltdog"
SLUG = "haltdog"
TAGLINE = "The sleep-safe kill switch for AI agents."
SHORT_PITCH = "Stops runaway agent loops and token burns before they hit your card."
COMPANY = "LEAF GLOW PTY LTD"
ENV_PREFIX = "HALTDOG_"
HEADER_PREFIX = "x-haltdog-"


def _as_module() -> bool:
    """Started as `python -m haltdog`, by a person: the service starts it the same way, and names other commands."""
    return Path(sys.argv[0] if sys.argv else "").parts[-2:] == (SLUG, "__main__.py") and sys.argv[1:2] != ["run"]


def command(words: str, env: Mapping[str, str] | None = None) -> str:
    """A command line that works from here (D4B2-P2-01): `npx haltdog run` for someone who came through npx,
    `haltdog run` where that is a command, `python3 -m haltdog run` for a copy in a Python environment that is not on
    the PATH and was started so, else npx when it is there."""
    env = os.environ if env is None else env
    through_npx = "npm/" in (env.get("npm_config_user_agent") or "") or bool(env.get("npm_execpath"))
    if not through_npx and not shutil.which(SLUG) and _as_module():
        python = f'"{sys.executable}"' if os.name == "nt" else shlex.quote(sys.executable)
        return f"{python} -m {SLUG} {words}"
    npx = through_npx or (shutil.which("npx") and not shutil.which(SLUG))
    return f"{'npx ' if npx else ''}{SLUG} {words}"
