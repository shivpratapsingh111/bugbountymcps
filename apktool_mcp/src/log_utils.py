"""
Logging utilities for Apktool MCP Server.

All logs are sent to stderr to avoid interfering with
the JSON communication on stdout between the MCP client and server.
"""

from __future__ import annotations

import os
import sys
from enum import IntEnum


class LogLevel(IntEnum):
    ERROR = 0
    WARN = 1
    INFO = 2
    DEBUG = 3


# Resolved once at import time; controlled via LOG_LEVEL env var.
_CURRENT_LEVEL: LogLevel = LogLevel(
    min(int(os.environ.get("LOG_LEVEL", str(LogLevel.INFO.value))), LogLevel.DEBUG.value)
)


def log(level: LogLevel, message: str) -> None:
    """Log *message* at *level* to stderr (never stdout)."""
    if level <= _CURRENT_LEVEL:
        prefix = level.name
        print(f"[{prefix}] {message}", file=sys.stderr, flush=True)
