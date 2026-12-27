"""Product naming in one place. Rename the product by editing this file only."""

from __future__ import annotations

import os
import shutil
from collections.abc import Mapping

NAME = "Haltdog"
SLUG = "haltdog"
TAGLINE = "The sleep-safe kill switch for AI agents."
SHORT_PITCH = "Stops runaway agent loops and token burns before they hit your card."
COMPANY = "LEAF GLOW PTY LTD"
ENV_PREFIX = "HALTDOG_"
HEADER_PREFIX = "x-haltdog-"


def command(words: str, env: Mapping[str, str] | None = None) -> str:
    """A command line that works from here (D4B2-P2-01): `npx haltdog run` for someone who has npx but no haltdog
    command (or came through npx), else `haltdog run`."""
    env = os.environ if env is None else env
    through_npx = "npm/" in (env.get("npm_config_user_agent") or "") or bool(env.get("npm_execpath"))
    npx = through_npx or (shutil.which("npx") and not shutil.which(SLUG))
    return f"{'npx ' if npx else ''}{SLUG} {words}"
