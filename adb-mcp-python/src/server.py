"""
ADB MCP Server (Python)
-----------------------

Common tools:
- adb_devices: List connected devices
- inspect_ui: THE MAIN TOOL to check which app is currently on screen
- dump_image: Take a screenshot of the current screen
- adb_shell: Run shell commands on the device

Logging:
- Default log level is INFO (shows important operations)
- For detailed logs, run with: LOG_LEVEL=3 python -m src.server
- Log levels: 0=ERROR, 1=WARN, 2=INFO, 3=DEBUG
"""

from __future__ import annotations

import asyncio
import base64
import os
import subprocess
import tempfile
import uuid
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .adb import run_adb, execute_adb_command, build_device_args, split_command_arguments, AdbError, MAX_PUSH_SIZE
from .log_utils import log, LogLevel

# ========== Tool Descriptions ==========

ADB_DEVICES_TOOL_DESCRIPTION = (
    "Lists all connected Android devices and emulators with their status and details. "
    "Use this tool to identify available devices for interaction, verify device connections, "
    "and obtain device identifiers needed for other ADB commands. "
    "Returns a table of device IDs with connection states (device, offline, unauthorized, etc.). "
    "Useful before running any device-specific commands to ensure the target device is connected."
)

INSPECT_UI_TOOL_DESCRIPTION = (
    "Captures the complete UI hierarchy of the current screen as an XML document. "
    "This provides structured XML data that can be parsed to identify UI elements and their properties. "
    "Essential for UI automation, determining current app state, and identifying interactive elements. "
    "Returns the UI structure including all elements, their IDs, text values, bounds, and clickable states. "
    "This is significantly more useful than screenshots for AI processing and automation tasks."
)

ADB_SHELL_TOOL_DESCRIPTION = (
    "Executes a shell command on a connected Android device or emulator. "
    "Use this for running Android system commands, managing files and permissions, "
    "controlling device settings, or interacting with Android components. "
    "Supports all standard shell commands available on Android (ls, pm, am, settings, etc.). "
    "Specify a device ID to target a specific device when multiple devices are connected."
)

ADB_INSTALL_TOOL_DESCRIPTION = (
    "Installs an Android application (APK) on a connected device or emulator. "
    "Use this for deploying applications, testing new builds, or updating existing apps. "
    "Provide the local path to the APK file for installation. "
    "Automatically handles the installation process, including replacing existing versions. "
    "Specify a device ID when working with multiple connected devices."
)

ADB_LOGCAT_TOOL_DESCRIPTION = (
    "Retrieves Android system and application logs from a connected device. "
    "Ideal for debugging app behavior, monitoring system events, and identifying errors. "
    "Supports filtering by log tags or expressions to narrow down relevant information. "
    "Results can be limited to a specific number of lines, making it useful for both brief checks and detailed analysis. "
    "Use when troubleshooting crashes, unexpected behavior, or performance issues."
)

ADB_PULL_TOOL_DESCRIPTION = (
    "Transfers a file from a connected Android device to the server. "
    "Use this to retrieve app data files, logs, configurations, or any accessible file from the device. "
    "The file content can be returned as base64-encoded data or as a success message. "
    "Requires the full path to the file on the device. "
    "Useful for data extraction, log collection, and backing up device files."
)

ADB_PUSH_TOOL_DESCRIPTION = (
    "Transfers a file from the server to a connected Android device. "
    "Useful for uploading test data, configuration files, media content, or any file needed on the device. "
    "The file must be provided as base64-encoded content. "
    "Requires specifying the full destination path on the device where the file should be placed. "
    "Use this when setting up test environments, restoring backups, or modifying device files."
)

ADB_DUMP_IMAGE_TOOL_DESCRIPTION = (
    "Captures the current screen of a connected Android device. "
    "FOR HUMAN VIEWING ONLY: This tool provides a visual image that cannot be easily processed programmatically. "
    "The screenshot shows exactly what appears on the device screen at the moment of capture. "
    "The default behavior returns a success message. Use asBase64=true to get the image as base64-encoded data. "
    "No additional parameters required beyond an optional device ID. "
    "Use when you need to visually verify UI elements for human inspection only. "
    "NOTE: For programmatic analysis or to identify UI elements, use inspect_ui instead."
)

ADB_ACTIVITY_MANAGER_TOOL_DESCRIPTION = (
    "Executes Activity Manager (am) commands on a connected Android device. "
    "Supports starting activities, broadcasting intents, force-stopping packages, and other 'am' subcommands. "
    "Specify the subcommand (e.g. 'start', 'broadcast', 'force-stop') and arguments as you would in adb shell am. "
    "Example: amCommand='start', amArgs='-a android.intent.action.VIEW -d http://www.example.com'"
)

ADB_PACKAGE_MANAGER_TOOL_DESCRIPTION = (
    "Executes Package Manager (pm) commands on a connected Android device. "
    "Supports listing packages, installing/uninstalling apps, managing permissions, and other 'pm' subcommands. "
    "Common commands include: 'list packages', 'install', 'uninstall', 'grant', 'revoke', 'clear', 'enable', 'disable'. "
    "Example: pmCommand='list', pmArgs='packages -3' (lists third-party packages) or "
    "pmCommand='grant', pmArgs='com.example.app android.permission.CAMERA'"
)

# ========== Server Setup ==========

mcp = FastMCP("ADB MCP Server")


# ========== Helpers ==========


def _unique_remote_path(base: str, ext: str) -> str:
    """Generate a unique remote path on the device to avoid concurrent collisions."""
    return f"{base}_{uuid.uuid4().hex[:8]}{ext}"


def _cleanup_temp(path: str) -> None:
    """Safely remove a temporary file."""
    try:
        os.unlink(path)
        log(LogLevel.DEBUG, f"Cleaned up temp file: {path}")
    except OSError as e:
        log(LogLevel.WARN, f"Failed to clean up temp file {path}: {e}")


async def _fire_and_forget_rm(device_args: list[str], remote_path: str) -> None:
    """Remove a remote file without blocking the caller."""
    try:
        await run_adb([*device_args, "shell", "rm", "-f", remote_path])
    except Exception as e:
        log(LogLevel.WARN, f"Failed to clean up remote file {remote_path}: {e}")


# ========== Resources ==========


@mcp.resource("adb://version")
async def adb_version() -> str:
    """Returns ADB version information."""
    try:
        stdout, _ = await run_adb(["version"])
        return stdout
    except Exception as e:
        log(LogLevel.ERROR, f"Error retrieving ADB version: {e}")
        return f"Error retrieving ADB version: {e}"


@mcp.resource("adb://devices")
async def device_list_resource() -> str:
    """Returns formatted device list with details."""
    try:
        stdout, _ = await run_adb(["devices", "-l"])
        return stdout
    except Exception as e:
        log(LogLevel.ERROR, f"Error retrieving device list: {e}")
        return f"Error retrieving device list: {e}"


# ========== Tools ==========

# ===== Device Management Tools =====


@mcp.tool(description=ADB_DEVICES_TOOL_DESCRIPTION)
async def adb_devices() -> str:
    """Lists all connected Android devices and emulators."""
    log(LogLevel.INFO, "Listing connected devices")
    return await execute_adb_command(["devices"], "Error executing adb devices")


@mcp.tool(description=INSPECT_UI_TOOL_DESCRIPTION)
async def inspect_ui(
    device: str | None = None,
    outputPath: str | None = None,
    asBase64: bool = False,
) -> str:
    """Captures the complete UI hierarchy of the current screen as XML."""
    log(LogLevel.INFO, "Dumping UI hierarchy")

    device_args = build_device_args(device)
    if outputPath and outputPath.strip():
        remote_path = outputPath.strip()
    else:
        remote_path = _unique_remote_path("/sdcard/window_dump", ".xml")

    fd, temp_file = tempfile.mkstemp(prefix="adb-mcp-", suffix="-window_dump.xml")
    os.close(fd)

    try:
        await run_adb([*device_args, "shell", "uiautomator", "dump", remote_path])
        await run_adb([*device_args, "pull", remote_path, temp_file])

        data = Path(temp_file).read_bytes()

        # Fire-and-forget remote cleanup (don't block on it)
        asyncio.create_task(_fire_and_forget_rm(device_args, remote_path))

        if asBase64:
            log(LogLevel.INFO, "UI hierarchy dumped successfully as base64")
            return base64.b64encode(data).decode("ascii")
        else:
            log(LogLevel.INFO, "UI hierarchy dumped successfully as plain text")
            return data.decode("utf-8", errors="replace")

    except Exception as e:
        # Still attempt remote cleanup on error
        asyncio.create_task(_fire_and_forget_rm(device_args, remote_path))
        log(LogLevel.ERROR, f"Error dumping UI hierarchy: {e}")
        raise AdbError(f"Error dumping UI hierarchy: {e}") from e
    finally:
        _cleanup_temp(temp_file)


@mcp.tool(description=ADB_SHELL_TOOL_DESCRIPTION)
async def adb_shell(
    command: str,
    device: str | None = None,
) -> str:
    """Executes a shell command on a connected Android device."""
    log(LogLevel.INFO, f"Executing shell command: {command}")

    device_args = build_device_args(device)
    trimmed = command.strip()
    if not trimmed:
        raise AdbError("Shell command must not be empty")

    return await execute_adb_command(
        [*device_args, "shell", trimmed],
        "Error executing shell command",
    )


@mcp.tool(description=ADB_INSTALL_TOOL_DESCRIPTION)
async def adb_install(
    apkPath: str,
    device: str | None = None,
) -> str:
    """Installs an APK on a connected device."""
    log(LogLevel.INFO, f"Installing APK file from path: {apkPath}")

    device_args = build_device_args(device)
    apk = apkPath.strip()
    if not apk:
        raise AdbError("APK path must not be empty")

    result = await execute_adb_command(
        [*device_args, "install", "-r", apk],
        "Error installing APK",
    )
    log(LogLevel.INFO, "APK installed successfully")
    return result


@mcp.tool(description=ADB_LOGCAT_TOOL_DESCRIPTION)
async def adb_logcat(
    filter: str | None = None,
    device: str | None = None,
    lines: int = 50,
) -> str:
    """Retrieves Android system and application logs."""
    filter_expr = filter if filter else ""
    log(LogLevel.INFO, f"Reading logcat ({lines} lines, filter: {filter_expr or 'none'})")

    device_args = build_device_args(device)
    filter_args = split_command_arguments(filter_expr) if filter_expr else []

    # Use -t N to let ADB limit output natively instead of reading the entire buffer
    line_limit = max(lines, 1)
    adb_args = [*device_args, "logcat", "-d", "-t", str(line_limit), *filter_args]

    try:
        stdout, stderr = await run_adb(adb_args)
        if stderr:
            log(LogLevel.WARN, f"logcat returned stderr: {stderr}")

        return stdout
    except Exception as e:
        log(LogLevel.ERROR, f"Error reading logcat: {e}")
        raise AdbError(f"Error reading logcat: {e}") from e


@mcp.tool(description=ADB_PULL_TOOL_DESCRIPTION)
async def adb_pull(
    remotePath: str,
    device: str | None = None,
    asBase64: bool = True,
) -> str:
    """Transfers a file from a connected Android device to the server."""
    log(LogLevel.INFO, f"Pulling file from device: {remotePath}")

    device_args = build_device_args(device)
    remote = remotePath.strip()
    if not remote:
        raise AdbError("Remote path must not be empty")

    suffix = Path(remote).suffix or ""
    fd, temp_file = tempfile.mkstemp(prefix="adb-mcp-", suffix=suffix)
    os.close(fd)

    try:
        stdout, stderr = await run_adb([*device_args, "pull", remote, temp_file])
        if stderr:
            log(LogLevel.WARN, f"adb pull reported stderr: {stderr}")

        if asBase64:
            data = Path(temp_file).read_bytes()
            log(LogLevel.INFO, f"File pulled from device successfully: {remote}")
            return base64.b64encode(data).decode("ascii")
        else:
            log(LogLevel.INFO, f"File pulled from device successfully: {remote}")
            return stdout

    except AdbError:
        raise
    except Exception as e:
        log(LogLevel.ERROR, f"Error pulling file: {e}")
        raise AdbError(f"Error pulling file: {e}") from e
    finally:
        _cleanup_temp(temp_file)


@mcp.tool(description=ADB_PUSH_TOOL_DESCRIPTION)
async def adb_push(
    fileBase64: str,
    remotePath: str,
    device: str | None = None,
) -> str:
    """Transfers a file from the server to a connected Android device."""
    log(LogLevel.INFO, f"Pushing file to device: {remotePath}")

    # Guard against oversized payloads before decoding
    estimated_decoded_size = len(fileBase64) * 3 // 4
    if estimated_decoded_size > MAX_PUSH_SIZE:
        raise AdbError(
            f"Payload too large: ~{estimated_decoded_size // (1024 * 1024)} MB "
            f"exceeds {MAX_PUSH_SIZE // (1024 * 1024)} MB limit"
        )

    device_args = build_device_args(device)
    remote = remotePath.strip()
    if not remote:
        raise AdbError("Remote path must not be empty")

    suffix = Path(remote).suffix or ""
    fd, temp_file = tempfile.mkstemp(prefix="adb-mcp-", suffix=suffix)
    os.close(fd)

    try:
        file_data = base64.b64decode(fileBase64)
        Path(temp_file).write_bytes(file_data)

        result = await execute_adb_command(
            [*device_args, "push", temp_file, remote],
            "Error pushing file",
        )
        log(LogLevel.INFO, f"File pushed to device successfully: {remote}")
        return result

    except AdbError:
        raise
    except Exception as e:
        log(LogLevel.ERROR, f"Error pushing file: {e}")
        raise AdbError(f"Error pushing file: {e}") from e
    finally:
        _cleanup_temp(temp_file)


@mcp.tool(description=ADB_DUMP_IMAGE_TOOL_DESCRIPTION)
async def dump_image(
    device: str | None = None,
    asBase64: bool = False,
) -> str:
    """Captures the current screen of a connected Android device."""
    log(LogLevel.INFO, "Taking device screenshot")

    device_args = build_device_args(device)
    fd, temp_file = tempfile.mkstemp(prefix="adb-mcp-", suffix="-screenshot.png")
    os.close(fd)
    remote_path = _unique_remote_path("/sdcard/screenshot", ".png")

    try:
        await run_adb([*device_args, "shell", "screencap", "-p", remote_path])
        await run_adb([*device_args, "pull", remote_path, temp_file])

        if asBase64:
            data = Path(temp_file).read_bytes()
            # Fire-and-forget remote cleanup after reading
            asyncio.create_task(_fire_and_forget_rm(device_args, remote_path))
            log(LogLevel.INFO, "Screenshot captured and converted to base64 successfully")
            return base64.b64encode(data).decode("ascii")
        else:
            asyncio.create_task(_fire_and_forget_rm(device_args, remote_path))
            log(LogLevel.INFO, "Screenshot captured successfully")
            return "Screenshot captured successfully"

    except Exception as e:
        asyncio.create_task(_fire_and_forget_rm(device_args, remote_path))
        log(LogLevel.ERROR, f"Error taking screenshot: {e}")
        raise AdbError(f"Error taking screenshot: {e}") from e
    finally:
        _cleanup_temp(temp_file)


# ===== Activity Manager Tool =====


@mcp.tool(description=ADB_ACTIVITY_MANAGER_TOOL_DESCRIPTION)
async def adb_activity_manager(
    amCommand: str,
    amArgs: str | None = None,
    device: str | None = None,
) -> str:
    """Executes Activity Manager (am) commands on a connected Android device."""
    log(LogLevel.INFO, f"Executing Activity Manager command: am {amCommand} {amArgs or ''}")

    device_args = build_device_args(device)
    cmd = amCommand.strip()
    if not cmd:
        raise AdbError("Activity Manager command must not be empty")

    additional = split_command_arguments(amArgs) if amArgs else []
    return await execute_adb_command(
        [*device_args, "shell", "am", cmd, *additional],
        "Error executing Activity Manager command",
    )


# ===== Package Manager Tool =====


@mcp.tool(description=ADB_PACKAGE_MANAGER_TOOL_DESCRIPTION)
async def adb_package_manager(
    pmCommand: str,
    pmArgs: str | None = None,
    device: str | None = None,
) -> str:
    """Executes Package Manager (pm) commands on a connected Android device."""
    log(LogLevel.INFO, f"Executing Package Manager command: pm {pmCommand} {pmArgs or ''}")

    device_args = build_device_args(device)
    cmd = pmCommand.strip()
    if not cmd:
        raise AdbError("Package Manager command must not be empty")

    additional = split_command_arguments(pmArgs) if pmArgs else []
    return await execute_adb_command(
        [*device_args, "shell", "pm", cmd, *additional],
        "Error executing Package Manager command",
    )


# ========== Server Startup ==========


def main() -> None:
    log(LogLevel.INFO, "Starting ADB MCP Server...")
    log(LogLevel.INFO, f"Current log level: {LogLevel(min(int(os.environ.get('LOG_LEVEL', LogLevel.INFO.value)), LogLevel.DEBUG.value)).name}")
    log(LogLevel.INFO, "To see more detailed logs, set LOG_LEVEL=3 environment variable")

    try:
        result = subprocess.run(["adb", "version"], capture_output=True, text=True, timeout=5)
        first_line = result.stdout.split("\n")[0]
        log(LogLevel.INFO, f"ADB detected: {first_line}")
    except Exception:
        log(LogLevel.WARN, "ADB not found in PATH. Please ensure Android Debug Bridge is installed and in your PATH.")

    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
