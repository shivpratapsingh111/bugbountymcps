"""
JADX command execution helpers and project management.

Handles running JADX CLI, managing decompiled output directories,
and providing search/analysis utilities over decompiled code.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .log_utils import log, LogLevel

MAX_BUFFER = 50 * 1024 * 1024  # 50 MB — decompiled output can be large
DEFAULT_TIMEOUT = 300  # 5 minutes — decompilation can be slow
SEARCH_TIMEOUT = 60  # 1 minute for search operations

# Default output root for decompiled projects
_OUTPUT_ROOT = Path(os.environ.get("JADX_OUTPUT_DIR", os.path.expanduser("~/.jadx-mcp/projects")))


class JadxError(Exception):
    """Raised when a JADX operation fails."""


def get_output_root() -> Path:
    """Return the root directory for decompiled projects."""
    _OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    return _OUTPUT_ROOT


def get_project_dir(project_name: str) -> Path:
    """Return the directory for a specific decompiled project."""
    _validate_name(project_name)
    return get_output_root() / project_name


def _validate_name(name: str) -> None:
    """Ensure project/file names don't contain path traversal."""
    if not name or ".." in name or name.startswith("/") or name.startswith("\\"):
        raise JadxError(f"Invalid name: {name!r} — must not be empty or contain path traversal")
    if not re.match(r"^[\w.\-]+$", name):
        raise JadxError(f"Invalid name: {name!r} — only alphanumeric, dot, dash, underscore allowed")


async def run_jadx(args: list[str], timeout: float = DEFAULT_TIMEOUT) -> tuple[str, str]:
    """Run ``jadx <args>`` and return (stdout, stderr) as strings.

    Raises ``JadxError`` on non-zero exit code or timeout.
    """
    jadx_bin = os.environ.get("JADX_PATH", "jadx")
    cmd = [jadx_bin, *args]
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
        raise JadxError(f"jadx command timed out after {timeout}s: {' '.join(cmd)}")

    stdout = stdout_bytes.decode("utf-8", errors="replace")
    stderr = stderr_bytes.decode("utf-8", errors="replace")

    if proc.returncode != 0:
        error_text = stderr.strip() or stdout.strip() or f"jadx exited with code {proc.returncode}"
        raise JadxError(error_text)

    return stdout, stderr


def list_projects() -> list[dict[str, str]]:
    """List all decompiled projects."""
    root = get_output_root()
    projects = []
    for entry in sorted(root.iterdir()):
        if entry.is_dir():
            manifest = entry / "resources" / "AndroidManifest.xml"
            has_manifest = manifest.exists()
            projects.append({
                "name": entry.name,
                "path": str(entry),
                "has_manifest": str(has_manifest),
            })
    return projects


def resolve_project(project_name: str) -> Path:
    """Resolve and validate that a project directory exists."""
    proj_dir = get_project_dir(project_name)
    if not proj_dir.exists():
        raise JadxError(
            f"Project '{project_name}' not found. "
            f"Use decompile_apk to decompile an APK first. "
            f"Available projects: {[p['name'] for p in list_projects()]}"
        )
    return proj_dir


def parse_manifest(project_name: str) -> ET.Element:
    """Parse AndroidManifest.xml from a decompiled project."""
    proj_dir = resolve_project(project_name)
    manifest_path = proj_dir / "resources" / "AndroidManifest.xml"
    if not manifest_path.exists():
        raise JadxError(f"AndroidManifest.xml not found in project '{project_name}'")
    try:
        tree = ET.parse(manifest_path)
        return tree.getroot()
    except ET.ParseError as e:
        raise JadxError(f"Failed to parse AndroidManifest.xml: {e}") from e


def _android_ns(attr: str) -> str:
    """Return the full namespaced attribute name for android: prefix."""
    return f"{{http://schemas.android.com/apk/res/android}}{attr}"


def extract_components(root: ET.Element) -> dict[str, list[dict]]:
    """Extract all declared components from a parsed manifest."""
    ns = _android_ns
    components: dict[str, list[dict]] = {
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }

    app = root.find("application")
    if app is None:
        return components

    tag_map = {
        "activity": "activities",
        "activity-alias": "activities",
        "service": "services",
        "receiver": "receivers",
        "provider": "providers",
    }

    for tag, key in tag_map.items():
        for elem in app.iter(tag):
            name = elem.get(ns("name"), "")
            exported = elem.get(ns("exported"), "unspecified")
            permission = elem.get(ns("permission"), "")
            enabled = elem.get(ns("enabled"), "true")

            intent_filters = []
            for if_elem in elem.iter("intent-filter"):
                actions = [a.get(ns("name"), "") for a in if_elem.iter("action")]
                categories = [c.get(ns("name"), "") for c in if_elem.iter("category")]
                data_elems = []
                for d in if_elem.iter("data"):
                    data_entry = {}
                    for attr in ("scheme", "host", "path", "pathPrefix", "pathPattern", "mimeType"):
                        val = d.get(ns(attr))
                        if val:
                            data_entry[attr] = val
                    if data_entry:
                        data_elems.append(data_entry)
                intent_filters.append({
                    "actions": actions,
                    "categories": categories,
                    "data": data_elems,
                })

            component = {
                "name": name,
                "exported": exported,
                "enabled": enabled,
            }
            if permission:
                component["permission"] = permission
            if intent_filters:
                component["intentFilters"] = intent_filters

            # For providers, grab authorities
            if tag == "provider":
                authorities = elem.get(ns("authorities"), "")
                if authorities:
                    component["authorities"] = authorities
                grant_uri = elem.get(ns("grantUriPermissions"), "")
                if grant_uri:
                    component["grantUriPermissions"] = grant_uri

            components[key].append(component)

    return components


def find_exported_components(root: ET.Element) -> dict[str, list[dict]]:
    """Find components that are exported (explicitly or implicitly via intent-filters)."""
    all_comps = extract_components(root)
    exported: dict[str, list[dict]] = {}

    for comp_type, comp_list in all_comps.items():
        exp_list = []
        for comp in comp_list:
            is_exported = comp["exported"] == "true"
            # Components with intent-filters are implicitly exported (pre-Android 12)
            has_filters = bool(comp.get("intentFilters"))
            if is_exported or (comp["exported"] == "unspecified" and has_filters):
                exp_list.append(comp)
        if exp_list:
            exported[comp_type] = exp_list

    return exported


async def search_code(project_name: str, pattern: str, file_glob: str = "*.java",
                      case_insensitive: bool = False, max_results: int = 200) -> list[dict[str, str]]:
    """Search decompiled source code using ripgrep or fallback to Python regex."""
    proj_dir = resolve_project(project_name)
    sources_dir = proj_dir / "sources"
    if not sources_dir.exists():
        raise JadxError(f"No decompiled sources found in project '{project_name}'")

    results: list[dict[str, str]] = []

    # Try ripgrep first (much faster for large codebases)
    try:
        rg_args = ["rg", "--json", "-n", "--glob", file_glob, "-m", str(max_results)]
        if case_insensitive:
            rg_args.append("-i")
        rg_args.extend([pattern, str(sources_dir)])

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
                    # Make path relative to project dir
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

    # Fallback: Python regex search
    flags = re.IGNORECASE if case_insensitive else 0
    try:
        compiled = re.compile(pattern, flags)
    except re.error as e:
        raise JadxError(f"Invalid regex pattern: {e}") from e

    for java_file in sources_dir.rglob(file_glob):
        if not java_file.is_file():
            continue
        try:
            text = java_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            if compiled.search(line):
                rel_path = str(java_file.relative_to(proj_dir))
                results.append({
                    "file": rel_path,
                    "line": str(i),
                    "text": line.strip(),
                })
                if len(results) >= max_results:
                    return results

    return results
