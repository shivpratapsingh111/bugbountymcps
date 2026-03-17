"""
JADX MCP Server
----------------

Android APK decompilation and static analysis for bug bounty automation.

Tools:
- decompile_apk: Decompile an APK file using JADX
- list_projects: List all decompiled projects
- get_manifest: Extract and parse AndroidManifest.xml
- get_exported_components: Find exported activities, services, receivers, providers
- get_permissions: Extract declared and requested permissions
- search_source: Search decompiled Java/Kotlin source for patterns
- find_secrets: Scan for hardcoded secrets, API keys, tokens
- find_urls: Extract URLs and endpoints from decompiled code
- find_deeplinks: Extract deeplink schemes and URIs from manifest + code
- find_crypto_issues: Detect insecure cryptography usage
- find_webview_issues: Detect WebView security misconfigurations
- find_sql_issues: Detect potential SQL injection points
- read_source_file: Read a specific decompiled source file
- list_classes: List all decompiled classes/files in a project
- get_app_info: Get high-level app metadata from the manifest

Logging:
- Default log level is INFO (shows important operations)
- For detailed logs, run with: LOG_LEVEL=3 python -m src.server
- Log levels: 0=ERROR, 1=WARN, 2=INFO, 3=DEBUG
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .jadx import (
    JadxError,
    run_jadx,
    list_projects as _list_projects,
    resolve_project,
    get_project_dir,
    get_output_root,
    parse_manifest,
    extract_components,
    find_exported_components,
    search_code,
    _android_ns,
)
from .log_utils import log, LogLevel

# ========== Tool Descriptions ==========

DECOMPILE_APK_DESCRIPTION = (
    "Decompiles an Android APK file using JADX into Java source code and resources. "
    "This is the first step — run this before using any analysis tools. "
    "Provide the full local path to the APK file. "
    "Optionally specify a project name (defaults to the APK filename). "
    "Decompilation may take a few minutes for large APKs. "
    "The decompiled output is stored persistently and reused across sessions."
)

LIST_PROJECTS_DESCRIPTION = (
    "Lists all previously decompiled APK projects available for analysis. "
    "Returns project names and paths. Use this to find which projects are ready for analysis."
)

GET_MANIFEST_DESCRIPTION = (
    "Extracts and returns the full AndroidManifest.xml from a decompiled project. "
    "The manifest contains app permissions, components, intent filters, and metadata. "
    "Essential first step for understanding an app's attack surface."
)

GET_EXPORTED_COMPONENTS_DESCRIPTION = (
    "Finds all exported components (activities, services, receivers, content providers) in a decompiled app. "
    "Exported components are accessible to other apps and are primary attack surface targets. "
    "Includes intent filters, required permissions, and authorities for content providers. "
    "Components with intent-filters but no explicit exported=false are flagged as implicitly exported."
)

GET_PERMISSIONS_DESCRIPTION = (
    "Extracts all permissions from the AndroidManifest.xml — both requested (uses-permission) "
    "and custom-defined (permission) declarations. "
    "Highlights dangerous permissions and custom permissions with weak protection levels. "
    "Useful for identifying over-privileged apps and permission-based attack vectors."
)

SEARCH_SOURCE_DESCRIPTION = (
    "Searches decompiled Java/Kotlin source code using regex patterns. "
    "Supports case-insensitive search and file glob filtering. "
    "Returns matching file paths, line numbers, and line contents. "
    "Use this for custom pattern searches not covered by the specialized find_* tools."
)

FIND_SECRETS_DESCRIPTION = (
    "Scans decompiled source code for hardcoded secrets, API keys, tokens, passwords, and credentials. "
    "Checks for common patterns: AWS keys, Google API keys, Firebase URLs, JWT tokens, "
    "private keys, bearer tokens, basic auth, hardcoded passwords, and generic secret patterns. "
    "Returns categorized findings with file locations and matching lines."
)

FIND_URLS_DESCRIPTION = (
    "Extracts all URLs and API endpoints from decompiled source code. "
    "Finds HTTP/HTTPS URLs, IP addresses, and API path patterns. "
    "Useful for mapping the app's backend infrastructure, finding internal/staging endpoints, "
    "and identifying unencrypted HTTP connections."
)

FIND_DEEPLINKS_DESCRIPTION = (
    "Extracts deeplink URI schemes and patterns from both the manifest and source code. "
    "Analyzes intent-filter data elements for custom schemes, app links, and web links. "
    "Also searches code for programmatic deeplink handling. "
    "Deeplinks are a common attack surface for intent injection and unauthorized access."
)

FIND_CRYPTO_ISSUES_DESCRIPTION = (
    "Detects insecure cryptography usage in decompiled source code. "
    "Checks for: ECB mode, DES/3DES, MD5/SHA1 for security, hardcoded IVs, "
    "static seeds for SecureRandom, insecure PRNG, weak key sizes, "
    "and disabled certificate validation (TrustAllCerts). "
    "Critical for identifying data-at-rest and data-in-transit vulnerabilities."
)

FIND_WEBVIEW_ISSUES_DESCRIPTION = (
    "Detects WebView security misconfigurations in decompiled source code. "
    "Checks for: JavaScript enabled, file access from URLs, universal access, "
    "addJavascriptInterface usage, setAllowContentAccess, disabled safe browsing, "
    "mixed content mode, and loading untrusted URLs. "
    "WebView misconfigurations can lead to XSS, local file theft, and RCE."
)

FIND_SQL_ISSUES_DESCRIPTION = (
    "Detects potential SQL injection vulnerabilities in decompiled source code. "
    "Checks for: raw SQL queries with string concatenation, rawQuery calls, "
    "execSQL with dynamic input, direct ContentResolver queries, "
    "and unparameterized database operations. "
    "SQL injection in Android apps can expose local databases and content providers."
)

READ_SOURCE_FILE_DESCRIPTION = (
    "Reads and returns the contents of a specific decompiled source file. "
    "Provide the project name and the relative file path within the project "
    "(e.g., 'sources/com/example/app/MainActivity.java'). "
    "Use list_classes or search_source to find file paths first."
)

LIST_CLASSES_DESCRIPTION = (
    "Lists all decompiled Java/Kotlin class files in a project. "
    "Optionally filter by package name pattern (e.g., 'com.example.auth'). "
    "Returns relative file paths that can be used with read_source_file. "
    "Useful for understanding app structure and finding interesting classes to inspect."
)

GET_APP_INFO_DESCRIPTION = (
    "Returns high-level app metadata extracted from the manifest: "
    "package name, version, min/target SDK, debuggable flag, allowBackup flag, "
    "network security config, and component counts. "
    "Quick overview before diving into detailed analysis."
)

# ========== Server Setup ==========

mcp = FastMCP("JADX MCP Server")

# ========== Security Pattern Definitions ==========

SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "AWS Secret Key": r'(?i)aws[_\-]?secret[_\-]?(?:access)?[_\-]?key[\s]*[=:]+\s*["\']?[\w/+=]{20,}',
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Google OAuth": r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
    "Firebase URL": r"https://[\w\-]+\.firebaseio\.com",
    "Firebase API Key": r'(?i)firebase[_\-]?(?:api)?[_\-]?key[\s]*[=:]+\s*["\']?[\w\-]+',
    "Generic API Key": r'(?i)(?:api[_\-]?key|apikey|api_secret)[\s]*[=:]+\s*["\']?[\w\-]{16,}',
    "Bearer Token": r'["\']Bearer\s+[A-Za-z0-9\-._~+/]+=*["\']',
    "Basic Auth": r'(?i)basic\s+[A-Za-z0-9+/]{10,}={0,2}',
    "JWT Token": r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+",
    "Private Key": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
    "Hardcoded Password": r'(?i)(?:password|passwd|pwd)[\s]*[=:]+\s*["\'][^\'"]{4,}["\']',
    "Generic Secret": r'(?i)(?:secret|token|credential)[\s]*[=:]+\s*["\'][^\'"]{8,}["\']',
    "Slack Token": r"xox[bpors]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
}

CRYPTO_PATTERNS = {
    "ECB Mode": r'(?i)["\']?AES/ECB',
    "DES Usage": r'(?i)DES(?:ede)?(?:/|["\'])',
    "MD5 for Security": r'MessageDigest\.getInstance\(\s*["\']MD5["\']\s*\)',
    "SHA1 for Security": r'MessageDigest\.getInstance\(\s*["\']SHA-?1["\']\s*\)',
    "Hardcoded IV": r'IvParameterSpec\(\s*(?:new\s+byte\s*\[|["\'])',
    "Static SecureRandom Seed": r'SecureRandom\(\s*\)|\.setSeed\(',
    "TrustAll Certificates": r'(?i)(?:TrustAll|AllTrust|InsecureTrust|X509TrustManager\s*\(\s*\)|checkServerTrusted.*\{\s*\})',
    "Hostname Verifier Bypass": r'(?i)(?:ALLOW_ALL_HOSTNAME_VERIFIER|HostnameVerifier.*return\s+true|verify.*\{\s*return\s+true)',
    "Weak Key Size": r'(?:KeyPairGenerator|KeyGenerator).*?(?:initialize|init)\(\s*(?:512|768|1024)\s*[,)]',
    "Insecure PRNG": r'\bjava\.util\.Random\b',
    "SSL Error Bypass": r'onReceivedSslError.*?\.proceed\(\)',
}

WEBVIEW_PATTERNS = {
    "JavaScript Enabled": r'setJavaScriptEnabled\(\s*true\s*\)',
    "File Access from URLs": r'setAllowFileAccessFromFileURLs\(\s*true\s*\)',
    "Universal Access": r'setAllowUniversalAccessFromFileURLs\(\s*true\s*\)',
    "JavaScript Interface": r'addJavascriptInterface\(',
    "Content Access": r'setAllowContentAccess\(\s*true\s*\)',
    "File Access": r'setAllowFileAccess\(\s*true\s*\)',
    "Safe Browsing Disabled": r'setSafeBrowsingEnabled\(\s*false\s*\)',
    "Mixed Content": r'setMixedContentMode\(\s*(?:MIXED_CONTENT_ALWAYS_ALLOW|0)\s*\)',
    "Load Data with Base URL": r'loadDataWithBaseURL\(',
    "evaluateJavascript": r'evaluateJavascript\(',
}

SQL_PATTERNS = {
    "Raw Query Concatenation": r'rawQuery\(\s*["\'].*?\+',
    "Raw Query": r'\.rawQuery\(',
    "execSQL Dynamic": r'execSQL\(\s*["\'].*?\+',
    "execSQL": r'\.execSQL\(',
    "String Concat in Query": r'(?:SELECT|INSERT|UPDATE|DELETE)\s+.*?\"\s*\+',
    "ContentResolver Query": r'contentResolver\.query\(',
    "Direct DB Query": r'\.query\(\s*["\']',
    "Unparameterized Selection": r'selection\s*=\s*["\'].*?\+',
}


# ========== Tools ==========

@mcp.tool(description=DECOMPILE_APK_DESCRIPTION)
async def decompile_apk(
    apkPath: str,
    projectName: str | None = None,
    decompileResources: bool = True,
) -> str:
    """Decompiles an Android APK file using JADX."""
    apk = apkPath.strip()
    if not apk:
        raise JadxError("APK path must not be empty")

    apk_path = Path(apk)
    if not apk_path.exists():
        raise JadxError(f"APK file not found: {apk}")

    name = projectName or apk_path.stem
    # Sanitize name
    name = re.sub(r"[^\w.\-]", "_", name)
    output_dir = get_project_dir(name)

    log(LogLevel.INFO, f"Decompiling APK: {apk} -> {output_dir}")

    args = [
        "--output-dir", str(output_dir),
        "--log-level", "warn",
    ]
    if not decompileResources:
        args.append("--no-res")
    args.append(apk)

    try:
        stdout, stderr = await run_jadx(args)
        log(LogLevel.INFO, f"Decompilation complete: {name}")

        # Count decompiled files
        java_count = sum(1 for _ in output_dir.rglob("*.java"))
        kt_count = sum(1 for _ in output_dir.rglob("*.kt"))
        xml_count = sum(1 for _ in output_dir.rglob("*.xml"))

        return (
            f"Decompilation successful.\n"
            f"Project: {name}\n"
            f"Output: {output_dir}\n"
            f"Files: {java_count} Java, {kt_count} Kotlin, {xml_count} XML\n"
            f"{stderr.strip() if stderr.strip() else ''}"
        ).strip()

    except JadxError:
        raise
    except Exception as e:
        log(LogLevel.ERROR, f"Decompilation failed: {e}")
        raise JadxError(f"Decompilation failed: {e}") from e


@mcp.tool(description=LIST_PROJECTS_DESCRIPTION)
async def list_decompiled_projects() -> str:
    """Lists all previously decompiled APK projects."""
    log(LogLevel.INFO, "Listing decompiled projects")
    projects = _list_projects()
    if not projects:
        return "No decompiled projects found. Use decompile_apk to decompile an APK first."
    return json.dumps(projects, indent=2)


@mcp.tool(description=GET_MANIFEST_DESCRIPTION)
async def get_manifest(projectName: str) -> str:
    """Returns the full AndroidManifest.xml content."""
    log(LogLevel.INFO, f"Reading manifest for project: {projectName}")
    proj_dir = resolve_project(projectName)
    manifest_path = proj_dir / "resources" / "AndroidManifest.xml"
    if not manifest_path.exists():
        raise JadxError(f"AndroidManifest.xml not found in project '{projectName}'")
    return manifest_path.read_text(encoding="utf-8", errors="replace")


@mcp.tool(description=GET_EXPORTED_COMPONENTS_DESCRIPTION)
async def get_exported_components(projectName: str) -> str:
    """Finds all exported components in a decompiled app."""
    log(LogLevel.INFO, f"Finding exported components for: {projectName}")
    root = parse_manifest(projectName)
    exported = find_exported_components(root)

    if not any(exported.values()):
        return "No exported components found."

    total = sum(len(v) for v in exported.values())
    result = f"Found {total} exported component(s):\n\n"
    result += json.dumps(exported, indent=2)
    return result


@mcp.tool(description=GET_PERMISSIONS_DESCRIPTION)
async def get_permissions(projectName: str) -> str:
    """Extracts all permissions from the manifest."""
    log(LogLevel.INFO, f"Extracting permissions for: {projectName}")
    root = parse_manifest(projectName)
    ns = _android_ns

    # Requested permissions
    requested = []
    for perm in root.iter("uses-permission"):
        name = perm.get(ns("name"), "")
        max_sdk = perm.get(ns("maxSdkVersion"), "")
        entry = {"name": name}
        if max_sdk:
            entry["maxSdkVersion"] = max_sdk
        requested.append(entry)

    # Custom-defined permissions
    defined = []
    for perm in root.iter("permission"):
        name = perm.get(ns("name"), "")
        protection = perm.get(ns("protectionLevel"), "normal")
        defined.append({"name": name, "protectionLevel": protection})

    # Categorize dangerous permissions
    DANGEROUS_PERMISSIONS = {
        "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
        "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
        "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
        "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.READ_PHONE_STATE", "android.permission.CALL_PHONE",
        "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG",
        "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS", "android.permission.READ_SMS",
        "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.BODY_SENSORS", "android.permission.ACTIVITY_RECOGNITION",
        "android.permission.NEARBY_WIFI_DEVICES", "android.permission.POST_NOTIFICATIONS",
    }

    dangerous = [p for p in requested if p["name"] in DANGEROUS_PERMISSIONS]
    weak_custom = [p for p in defined if p["protectionLevel"] in ("normal", "dangerous")]

    result = {
        "requestedPermissions": requested,
        "customPermissions": defined,
        "dangerousPermissions": dangerous,
        "weakCustomPermissions": weak_custom,
    }
    return json.dumps(result, indent=2)


@mcp.tool(description=SEARCH_SOURCE_DESCRIPTION)
async def search_source(
    projectName: str,
    pattern: str,
    fileGlob: str = "*.java",
    caseInsensitive: bool = False,
    maxResults: int = 200,
) -> str:
    """Searches decompiled source code using regex patterns."""
    log(LogLevel.INFO, f"Searching source in {projectName}: pattern={pattern}, glob={fileGlob}")
    results = await search_code(projectName, pattern, fileGlob, caseInsensitive, maxResults)
    if not results:
        return f"No matches found for pattern: {pattern}"
    return f"Found {len(results)} match(es):\n\n" + json.dumps(results, indent=2)


@mcp.tool(description=FIND_SECRETS_DESCRIPTION)
async def find_secrets(
    projectName: str,
    maxResults: int = 100,
) -> str:
    """Scans decompiled source for hardcoded secrets and credentials."""
    log(LogLevel.INFO, f"Scanning for secrets in: {projectName}")

    all_findings: dict[str, list[dict]] = {}
    total = 0

    for category, pattern in SECRET_PATTERNS.items():
        results = await search_code(projectName, pattern, "*.java", case_insensitive=False, max_results=maxResults)
        # Also search Kotlin files
        results.extend(await search_code(projectName, pattern, "*.kt", case_insensitive=False, max_results=maxResults))
        # Also search XML for Firebase URLs, etc.
        if category in ("Firebase URL", "Firebase API Key", "Google API Key"):
            results.extend(await search_code(projectName, pattern, "*.xml", case_insensitive=False, max_results=maxResults))

        if results:
            all_findings[category] = results
            total += len(results)

    if not all_findings:
        return "No hardcoded secrets or credentials detected."

    return f"Found {total} potential secret(s) across {len(all_findings)} categories:\n\n" + json.dumps(all_findings, indent=2)


@mcp.tool(description=FIND_URLS_DESCRIPTION)
async def find_urls(
    projectName: str,
    maxResults: int = 300,
) -> str:
    """Extracts URLs and API endpoints from decompiled code."""
    log(LogLevel.INFO, f"Extracting URLs from: {projectName}")

    url_patterns = {
        "HTTP URLs": r'https?://[^\s"\'<>\\)}\]]+',
        "IP Addresses": r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?::\d{1,5})?\b',
        "API Paths": r'["\'](?:/api/v?\d?/[\w/\-{}]+|/v\d+/[\w/\-{}]+)["\']',
    }

    all_findings: dict[str, list[dict]] = {}
    total = 0

    for category, pattern in url_patterns.items():
        results = await search_code(projectName, pattern, "*.java", max_results=maxResults)
        results.extend(await search_code(projectName, pattern, "*.kt", max_results=maxResults))
        if category == "HTTP URLs":
            results.extend(await search_code(projectName, pattern, "*.xml", max_results=maxResults))

        if results:
            all_findings[category] = results
            total += len(results)

    if not all_findings:
        return "No URLs or endpoints found."

    # Extract unique URLs for summary
    unique_urls: set[str] = set()
    for results in all_findings.values():
        for r in results:
            urls = re.findall(r'https?://[^\s"\'<>\\)}\]]+', r["text"])
            unique_urls.update(urls)

    summary = f"Found {total} URL reference(s). Unique URLs: {len(unique_urls)}\n\n"
    if unique_urls:
        http_urls = sorted(u for u in unique_urls if u.startswith("http://"))
        if http_urls:
            summary += f"INSECURE HTTP URLs ({len(http_urls)}):\n"
            for u in http_urls[:50]:
                summary += f"  - {u}\n"
            summary += "\n"

    summary += json.dumps(all_findings, indent=2)
    return summary


@mcp.tool(description=FIND_DEEPLINKS_DESCRIPTION)
async def find_deeplinks(projectName: str) -> str:
    """Extracts deeplink schemes and URIs from manifest and code."""
    log(LogLevel.INFO, f"Extracting deeplinks from: {projectName}")
    root = parse_manifest(projectName)
    ns = _android_ns

    deeplinks: list[dict] = []

    app = root.find("application")
    if app is not None:
        for activity in app.iter("activity"):
            act_name = activity.get(ns("name"), "")
            for intent_filter in activity.iter("intent-filter"):
                actions = [a.get(ns("name"), "") for a in intent_filter.iter("action")]
                has_view = "android.intent.action.VIEW" in actions
                for data in intent_filter.iter("data"):
                    scheme = data.get(ns("scheme"), "")
                    host = data.get(ns("host"), "")
                    path = data.get(ns("path"), "")
                    path_prefix = data.get(ns("pathPrefix"), "")
                    path_pattern = data.get(ns("pathPattern"), "")
                    mime_type = data.get(ns("mimeType"), "")

                    if scheme or host or mime_type:
                        uri = ""
                        if scheme:
                            uri = f"{scheme}://"
                            if host:
                                uri += host
                            if path:
                                uri += path
                            elif path_prefix:
                                uri += f"{path_prefix}*"
                            elif path_pattern:
                                uri += path_pattern

                        deeplinks.append({
                            "activity": act_name,
                            "scheme": scheme,
                            "host": host,
                            "uri": uri or f"{scheme}://" if scheme else "",
                            "path": path or path_prefix or path_pattern or "",
                            "mimeType": mime_type,
                            "hasViewAction": has_view,
                        })

    # Also search code for programmatic deeplink handling
    code_results = await search_code(
        projectName,
        r'(?:getData|getDataString|parseUri|Uri\.parse)\(',
        "*.java",
        max_results=50,
    )
    code_results.extend(await search_code(
        projectName,
        r'(?:getData|getDataString|parseUri|Uri\.parse)\(',
        "*.kt",
        max_results=50,
    ))

    result = {
        "manifestDeeplinks": deeplinks,
        "codeDeeplinkHandlers": code_results,
    }

    if not deeplinks and not code_results:
        return "No deeplinks found in manifest or code."

    return f"Found {len(deeplinks)} manifest deeplink(s) and {len(code_results)} code reference(s):\n\n" + json.dumps(result, indent=2)


@mcp.tool(description=FIND_CRYPTO_ISSUES_DESCRIPTION)
async def find_crypto_issues(
    projectName: str,
    maxResults: int = 100,
) -> str:
    """Detects insecure cryptography usage."""
    log(LogLevel.INFO, f"Scanning for crypto issues in: {projectName}")
    return await _run_pattern_scan(projectName, CRYPTO_PATTERNS, "crypto issue", maxResults)


@mcp.tool(description=FIND_WEBVIEW_ISSUES_DESCRIPTION)
async def find_webview_issues(
    projectName: str,
    maxResults: int = 100,
) -> str:
    """Detects WebView security misconfigurations."""
    log(LogLevel.INFO, f"Scanning for WebView issues in: {projectName}")
    return await _run_pattern_scan(projectName, WEBVIEW_PATTERNS, "WebView issue", maxResults)


@mcp.tool(description=FIND_SQL_ISSUES_DESCRIPTION)
async def find_sql_issues(
    projectName: str,
    maxResults: int = 100,
) -> str:
    """Detects potential SQL injection vulnerabilities."""
    log(LogLevel.INFO, f"Scanning for SQL issues in: {projectName}")
    return await _run_pattern_scan(projectName, SQL_PATTERNS, "SQL issue", maxResults)


@mcp.tool(description=READ_SOURCE_FILE_DESCRIPTION)
async def read_source_file(
    projectName: str,
    filePath: str,
    startLine: int | None = None,
    endLine: int | None = None,
) -> str:
    """Reads a specific decompiled source file."""
    log(LogLevel.INFO, f"Reading file: {projectName}/{filePath}")
    proj_dir = resolve_project(projectName)

    # Prevent path traversal
    requested = (proj_dir / filePath).resolve()
    if not str(requested).startswith(str(proj_dir.resolve())):
        raise JadxError("Path traversal detected — access denied")

    if not requested.exists():
        raise JadxError(f"File not found: {filePath}")
    if not requested.is_file():
        raise JadxError(f"Not a file: {filePath}")

    text = requested.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    if startLine is not None or endLine is not None:
        start = max((startLine or 1) - 1, 0)
        end = endLine or len(lines)
        lines = lines[start:end]
        # Add line numbers
        numbered = [f"{i + start + 1:6d} | {line}" for i, line in enumerate(lines)]
        return f"File: {filePath} (lines {start + 1}-{start + len(lines)})\n\n" + "\n".join(numbered)

    return f"File: {filePath} ({len(lines)} lines)\n\n" + text


@mcp.tool(description=LIST_CLASSES_DESCRIPTION)
async def list_classes(
    projectName: str,
    packageFilter: str | None = None,
    maxResults: int = 500,
) -> str:
    """Lists all decompiled class files in a project."""
    log(LogLevel.INFO, f"Listing classes in: {projectName}")
    proj_dir = resolve_project(projectName)
    sources_dir = proj_dir / "sources"

    if not sources_dir.exists():
        raise JadxError(f"No decompiled sources found in project '{projectName}'")

    classes: list[str] = []
    filter_pattern = packageFilter.replace(".", "/") if packageFilter else None

    for java_file in sorted(sources_dir.rglob("*.java")):
        rel = str(java_file.relative_to(proj_dir)).replace("\\", "/")
        if filter_pattern and filter_pattern not in rel:
            continue
        classes.append(rel)
        if len(classes) >= maxResults:
            break

    for kt_file in sorted(sources_dir.rglob("*.kt")):
        rel = str(kt_file.relative_to(proj_dir)).replace("\\", "/")
        if filter_pattern and filter_pattern not in rel:
            continue
        classes.append(rel)
        if len(classes) >= maxResults:
            break

    if not classes:
        msg = f"No classes found"
        if packageFilter:
            msg += f" matching '{packageFilter}'"
        return msg

    return f"Found {len(classes)} class(es):\n\n" + "\n".join(classes)


@mcp.tool(description=GET_APP_INFO_DESCRIPTION)
async def get_app_info(projectName: str) -> str:
    """Returns high-level app metadata from the manifest."""
    log(LogLevel.INFO, f"Getting app info for: {projectName}")
    root = parse_manifest(projectName)
    ns = _android_ns

    package = root.get("package", "unknown")
    version_code = root.get(ns("versionCode"), "unknown")
    version_name = root.get(ns("versionName"), "unknown")

    # SDK versions
    uses_sdk = root.find("uses-sdk")
    min_sdk = uses_sdk.get(ns("minSdkVersion"), "?") if uses_sdk is not None else "?"
    target_sdk = uses_sdk.get(ns("targetSdkVersion"), "?") if uses_sdk is not None else "?"

    # Application attributes
    app = root.find("application")
    debuggable = "false"
    allow_backup = "true"
    network_security_config = ""
    use_cleartext = ""

    if app is not None:
        debuggable = app.get(ns("debuggable"), "false")
        allow_backup = app.get(ns("allowBackup"), "true")
        network_security_config = app.get(ns("networkSecurityConfig"), "")
        use_cleartext = app.get(ns("usesCleartextTraffic"), "")

    # Count components
    components = extract_components(root)
    exported = find_exported_components(root)
    export_count = sum(len(v) for v in exported.values())
    total_components = sum(len(v) for v in components.values())

    # Count permissions
    perm_count = sum(1 for _ in root.iter("uses-permission"))

    info = {
        "package": package,
        "versionCode": version_code,
        "versionName": version_name,
        "minSdkVersion": min_sdk,
        "targetSdkVersion": target_sdk,
        "debuggable": debuggable,
        "allowBackup": allow_backup,
        "networkSecurityConfig": network_security_config or "not set",
        "usesCleartextTraffic": use_cleartext or "not set",
        "totalComponents": total_components,
        "exportedComponents": export_count,
        "requestedPermissions": perm_count,
    }

    # Security flags
    warnings: list[str] = []
    if debuggable == "true":
        warnings.append("APP IS DEBUGGABLE — critical in production builds")
    if allow_backup == "true":
        warnings.append("allowBackup=true — app data can be extracted via adb backup")
    if not network_security_config:
        warnings.append("No networkSecurityConfig — consider if cleartext traffic is restricted")
    if use_cleartext == "true":
        warnings.append("usesCleartextTraffic=true — allows unencrypted HTTP connections")
    if int(min_sdk) < 23 if min_sdk.isdigit() else False:
        warnings.append(f"minSdkVersion={min_sdk} — runtime permissions not enforced below API 23")

    if warnings:
        info["securityWarnings"] = warnings

    return json.dumps(info, indent=2)


# ========== Helpers ==========

async def _run_pattern_scan(
    project_name: str,
    patterns: dict[str, str],
    label: str,
    max_results: int,
) -> str:
    """Run a set of regex patterns against project source code."""
    all_findings: dict[str, list[dict]] = {}
    total = 0

    for category, pattern in patterns.items():
        results = await search_code(project_name, pattern, "*.java", max_results=max_results)
        results.extend(await search_code(project_name, pattern, "*.kt", max_results=max_results))
        if results:
            all_findings[category] = results
            total += len(results)

    if not all_findings:
        return f"No {label}s detected."

    return f"Found {total} potential {label}(s) across {len(all_findings)} categories:\n\n" + json.dumps(all_findings, indent=2)


# ========== Server Startup ==========

def main() -> None:
    log(LogLevel.INFO, "Starting JADX MCP Server...")
    log(LogLevel.INFO, f"Output directory: {get_output_root()}")
    log(LogLevel.INFO, f"Current log level: {LogLevel(min(int(os.environ.get('LOG_LEVEL', LogLevel.INFO.value)), LogLevel.DEBUG.value)).name}")
    log(LogLevel.INFO, "To see more detailed logs, set LOG_LEVEL=3 environment variable")

    try:
        jadx_bin = os.environ.get("JADX_PATH", "jadx")
        result = subprocess.run([jadx_bin, "--version"], capture_output=True, text=True, timeout=5)
        version = result.stdout.strip() or result.stderr.strip()
        log(LogLevel.INFO, f"JADX detected: {version}")
    except Exception:
        log(LogLevel.WARN, "JADX not found. Set JADX_PATH env var or ensure 'jadx' is in PATH.")

    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
