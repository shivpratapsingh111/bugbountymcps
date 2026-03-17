"""
ADB command execution helpers.

Mirrors the TypeScript helpers: runAdb, executeAdbCommand,
buildDeviceArgs, splitCommandArguments.
"""

from __future__ import annotations

import asyncio
import re
from .log_utils import log, LogLevel

MAX_BUFFER = 10 * 1024 * 1024  # 10 MB
DEFAULT_TIMEOUT = 30  # seconds

# Warnings that ADB emits on stderr but are not actual errors.
_NON_ERROR_WARNINGS = [
    "Warning: Activity not started, its current task has been brought to the front",
    "Warning: Activity not started, intent has been delivered to currently running top-most instance.",
]

# Patterns in stderr that indicate success, not failure (adb push/pull progress output).
_SUCCESS_STDERR_PATTERNS = [
    "file pushed",
    "file pulled",
    "files pushed",
    "files pulled",
    "file skipped",
    "files skipped",
]

# Allowed characters in device serial strings (alphanumeric, colon, dot, dash, underscore).
_DEVICE_ID_PATTERN = re.compile(r"^[a-zA-Z0-9.:_\-]+$")

# Max base64 payload size for adb_push (100 MB decoded ≈ 134 MB base64).
MAX_PUSH_SIZE = 100 * 1024 * 1024


class AdbError(Exception):
    """Raised when an ADB command fails."""


async def run_adb(args: list[str], timeout: float = DEFAULT_TIMEOUT) -> tuple[str, str]:
    """Run ``adb <args>`` and return (stdout, stderr) as strings.

    Raises ``AdbError`` on non-zero exit code or timeout.
    """
    proc = await asyncio.create_subprocess_exec(
        "adb",
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        limit=MAX_BUFFER,
    )
    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(), timeout=timeout
        )
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise AdbError(f"adb command timed out after {timeout}s: adb {' '.join(args)}")

    stdout = stdout_bytes.decode("utf-8", errors="replace")
    stderr = stderr_bytes.decode("utf-8", errors="replace")

    if proc.returncode != 0:
        raise AdbError(stderr.strip() or stdout.strip() or f"adb exited with code {proc.returncode}")

    return stdout, stderr


async def execute_adb_command(args: list[str], error_message: str) -> str:
    """Execute an ADB command and return the output text.

    Returns the stdout text on success.
    Raises ``AdbError`` on failure (FastMCP converts this to isError=True).
    """
    command_string = " ".join(["adb", *args])
    try:
        log(LogLevel.DEBUG, f"Executing command: {command_string}")
        stdout, stderr = await run_adb(args)
        stderr_text = stderr.strip()

        # If returncode was 0 (we got here), stderr is informational unless
        # it looks like an actual error. Use returncode as the primary signal.
        if stderr_text:
            # adb push/pull write progress to stderr — not an error
            if any(p in stderr_text for p in _SUCCESS_STDERR_PATTERNS):
                log(LogLevel.DEBUG, f"Command progress (not error): {stderr_text}")
                return stdout or stderr_text

            # Known non-error warnings
            if any(w in stderr_text for w in _NON_ERROR_WARNINGS):
                log(LogLevel.WARN, f"Command warning (not error): {stderr_text}")
                return re.sub(r"^Error: ", "", stderr_text)

            # For commands whose stdout already has meaningful output,
            # stderr is often just supplementary info (e.g. "List of devices attached").
            if stdout.strip():
                log(LogLevel.DEBUG, f"Command stderr (informational): {stderr_text}")
            else:
                # No stdout and non-empty stderr with rc=0 — likely an error message
                log(LogLevel.ERROR, f"Command error: {stderr_text}")
                raise AdbError(f"Error: {stderr_text}")

        log(LogLevel.DEBUG, f"Command successful: {command_string}")
        summary = args[0] if args else command_string
        log(LogLevel.INFO, f"ADB command executed successfully: {summary}")
        return stdout or "Command executed successfully"

    except AdbError:
        raise
    except Exception as e:
        error_msg = str(e)
        log(LogLevel.ERROR, f"{error_message}: {error_msg}")
        raise AdbError(f"{error_message}: {error_msg}") from e


def build_device_args(device: str | None) -> list[str]:
    """Return ``['-s', device]`` when a device is specified, else ``[]``.

    Validates that the device string contains only safe characters.
    """
    if not device:
        return []
    if not _DEVICE_ID_PATTERN.match(device):
        raise AdbError(f"Invalid device ID: {device!r} — must be alphanumeric/colon/dot/dash/underscore")
    return ["-s", device]


def split_command_arguments(value: str) -> list[str]:
    """Split a command string respecting single/double quotes and backslash escapes.

    Faithfully mirrors the TypeScript ``splitCommandArguments`` implementation.
    """
    args: list[str] = []
    current: list[str] = []
    in_single_quote = False
    in_double_quote = False
    escape_next = False

    for char in value:
        if escape_next:
            current.append(char)
            escape_next = False
            continue

        if char == "\\":
            escape_next = True
            continue

        if char == "'" and not in_double_quote:
            in_single_quote = not in_single_quote
            continue

        if char == '"' and not in_single_quote:
            in_double_quote = not in_double_quote
            continue

        if char.isspace() and not in_single_quote and not in_double_quote:
            if current:
                args.append("".join(current))
                current = []
            continue

        current.append(char)

    if escape_next:
        current.append("\\")

    if current:
        args.append("".join(current))

    return args
