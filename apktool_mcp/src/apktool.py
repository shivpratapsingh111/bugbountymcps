"""
Apktool command execution helpers and project management.

Handles running apktool CLI, managing decoded/rebuilt APK directories,
and providing search/analysis utilities over smali code and resources.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .log_utils import log, LogLevel

MAX_BUFFER = 50 * 1024 * 1024  # 50 MB
DEFAULT_TIMEOUT = 300  # 5 minutes for decode/rebuild
SEARCH_TIMEOUT = 60

# Default output root for decoded projects
_OUTPUT_ROOT = Path(os.environ.get("APKTOOL_OUTPUT_DIR", os.path.expanduser("~/.apktool-mcp/projects")))


class ApktoolError(Exception):
    """Raised when an apktool operation fails."""


def get_output_root() -> Path:
    """Return the root directory for decoded projects."""
    _OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    return _OUTPUT_ROOT


def get_project_dir(project_name: str) -> Path:
    """Return the directory for a specific decoded project."""
    _validate_name(project_name)
    return get_output_root() / project_name


def _validate_name(name: str) -> None:
    """Ensure project/file names don't contain path traversal."""
    if not name or ".." in name or name.startswith("/") or name.startswith("\\"):
        raise ApktoolError(f"Invalid name: {name!r} — must not be empty or contain path traversal")
    if not re.match(r"^[\w.\-]+$", name):
        raise ApktoolError(f"Invalid name: {name!r} — only alphanumeric, dot, dash, underscore allowed")


async def run_apktool(args: list[str], timeout: float = DEFAULT_TIMEOUT) -> tuple[str, str]:
    """Run ``apktool <args>`` and return (stdout, stderr) as strings.

    Raises ``ApktoolError`` on non-zero exit code or timeout.
    """
    apktool_bin = os.environ.get("APKTOOL_PATH", "apktool")
    cmd = [apktool_bin, *args]
    log(LogLevel.DEBUG, f"Running: {' '.join(cmd)}")

    proc = await asyncio.create_subprocess_exec(
        *cmd,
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
        raise ApktoolError(f"apktool command timed out after {timeout}s: {' '.join(cmd)}")

    stdout = stdout_bytes.decode("utf-8", errors="replace")
    stderr = stderr_bytes.decode("utf-8", errors="replace")

    if proc.returncode != 0:
        error_text = stderr.strip() or stdout.strip() or f"apktool exited with code {proc.returncode}"
        raise ApktoolError(error_text)

    return stdout, stderr


def list_projects() -> list[dict[str, str]]:
    """List all decoded projects."""
    root = get_output_root()
    projects = []
    for entry in sorted(root.iterdir()):
        if entry.is_dir():
            manifest = entry / "AndroidManifest.xml"
            apktool_yml = entry / "apktool.yml"
            projects.append({
                "name": entry.name,
                "path": str(entry),
                "has_manifest": str(manifest.exists()),
                "has_apktool_yml": str(apktool_yml.exists()),
            })
    return projects


def resolve_project(project_name: str) -> Path:
    """Resolve and validate that a project directory exists."""
    proj_dir = get_project_dir(project_name)
    if not proj_dir.exists():
        raise ApktoolError(
            f"Project '{project_name}' not found. "
            f"Use decode_apk to decode an APK first. "
            f"Available projects: {[p['name'] for p in list_projects()]}"
        )
    return proj_dir


def _android_ns(attr: str) -> str:
    """Return the full namespaced attribute name for android: prefix."""
    return f"{{http://schemas.android.com/apk/res/android}}{attr}"


def parse_manifest(project_name: str) -> ET.Element:
    """Parse AndroidManifest.xml from a decoded project.

    Apktool puts the manifest at the project root, not under resources/.
    """
    proj_dir = resolve_project(project_name)
    manifest_path = proj_dir / "AndroidManifest.xml"
    if not manifest_path.exists():
        raise ApktoolError(f"AndroidManifest.xml not found in project '{project_name}'")
    try:
        tree = ET.parse(manifest_path)
        return tree.getroot()
    except ET.ParseError as e:
        raise ApktoolError(f"Failed to parse AndroidManifest.xml: {e}") from e


def parse_apktool_yml(project_name: str) -> dict:
    """Parse apktool.yml for build metadata."""
    proj_dir = resolve_project(project_name)
    yml_path = proj_dir / "apktool.yml"
    if not yml_path.exists():
        raise ApktoolError(f"apktool.yml not found in project '{project_name}'")

    text = yml_path.read_text(encoding="utf-8", errors="replace")
    # Simple YAML-like parsing (avoid pyyaml dependency)
    result: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if ":" in line and not line.startswith("#") and not line.startswith("-"):
            key, _, val = line.partition(":")
            result[key.strip()] = val.strip().strip("'\"")
    return result


async def search_smali(project_name: str, pattern: str, file_glob: str = "*.smali",
                       case_insensitive: bool = False, max_results: int = 200) -> list[dict[str, str]]:
    """Search smali code using ripgrep or fallback to Python regex."""
    proj_dir = resolve_project(project_name)
    smali_dirs = [d for d in proj_dir.iterdir() if d.is_dir() and d.name.startswith("smali")]
    if not smali_dirs:
        raise ApktoolError(f"No smali directories found in project '{project_name}'")

    results: list[dict[str, str]] = []

    for smali_dir in smali_dirs:
        # Try ripgrep first
        try:
            rg_args = ["rg", "--json", "-n", "--glob", file_glob, "-m", str(max_results)]
            if case_insensitive:
                rg_args.append("-i")
            rg_args.extend([pattern, str(smali_dir)])

            proc = await asyncio.create_subprocess_exec(
                *rg_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=MAX_BUFFER,
            )
            stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=SEARCH_TIMEOUT)
            stdout = stdout_bytes.decode("utf-8", errors="replace")

            for line in stdout.strip().splitlines():
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if entry.get("type") == "match":
                        data = entry["data"]
                        filepath = data["path"]["text"]
                        rel_path = str(Path(filepath).relative_to(proj_dir))
                        line_num = str(data["line_number"])
                        line_text = data["lines"]["text"].rstrip("\n")
                        results.append({
                            "file": rel_path,
                            "line": line_num,
                            "text": line_text,
                        })
                except (json.JSONDecodeError, KeyError):
                    continue

            if len(results) >= max_results:
                return results[:max_results]
            continue

        except FileNotFoundError:
            log(LogLevel.DEBUG, "ripgrep not found, falling back to Python regex search")

        # Fallback: Python regex
        flags = re.IGNORECASE if case_insensitive else 0
        try:
            compiled = re.compile(pattern, flags)
        except re.error as e:
            raise ApktoolError(f"Invalid regex pattern: {e}") from e

        for smali_file in smali_dir.rglob(file_glob):
            if not smali_file.is_file():
                continue
            try:
                text = smali_file.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), start=1):
                if compiled.search(line):
                    rel_path = str(smali_file.relative_to(proj_dir))
                    results.append({
                        "file": rel_path,
                        "line": str(i),
                        "text": line.strip(),
                    })
                    if len(results) >= max_results:
                        return results

    return results


async def search_resources(project_name: str, pattern: str, file_glob: str = "*.xml",
                           case_insensitive: bool = False, max_results: int = 200) -> list[dict[str, str]]:
    """Search resource files (XML, etc.) in a decoded project."""
    proj_dir = resolve_project(project_name)
    res_dir = proj_dir / "res"
    if not res_dir.exists():
        raise ApktoolError(f"No res/ directory found in project '{project_name}'")

    results: list[dict[str, str]] = []

    # Try ripgrep first
    try:
        rg_args = ["rg", "--json", "-n", "--glob", file_glob, "-m", str(max_results)]
        if case_insensitive:
            rg_args.append("-i")
        rg_args.extend([pattern, str(res_dir)])

        proc = await asyncio.create_subprocess_exec(
            *rg_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=MAX_BUFFER,
        )
        stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=SEARCH_TIMEOUT)
        stdout = stdout_bytes.decode("utf-8", errors="replace")

        for line in stdout.strip().splitlines():
            if not line:
                continue
            try:
                entry = json.loads(line)
                if entry.get("type") == "match":
                    data = entry["data"]
                    filepath = data["path"]["text"]
                    rel_path = str(Path(filepath).relative_to(proj_dir))
                    line_num = str(data["line_number"])
                    line_text = data["lines"]["text"].rstrip("\n")
                    results.append({
                        "file": rel_path,
                        "line": line_num,
                        "text": line_text,
                    })
            except (json.JSONDecodeError, KeyError):
                continue

        return results[:max_results]

    except FileNotFoundError:
        log(LogLevel.DEBUG, "ripgrep not found, falling back to Python regex search")

    # Fallback
    flags = re.IGNORECASE if case_insensitive else 0
    try:
        compiled = re.compile(pattern, flags)
    except re.error as e:
        raise ApktoolError(f"Invalid regex pattern: {e}") from e

    for xml_file in res_dir.rglob(file_glob):
        if not xml_file.is_file():
            continue
        try:
            text = xml_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            if compiled.search(line):
                rel_path = str(xml_file.relative_to(proj_dir))
                results.append({
                    "file": rel_path,
                    "line": str(i),
                    "text": line.strip(),
                })
                if len(results) >= max_results:
                    return results

    return results
