"""
Apktool MCP Server
-------------------

APK decoding, smali analysis, resource inspection, and APK rebuilding
for Android bug bounty automation.

Tools:
- decode_apk: Decode an APK into smali + resources using apktool
- list_projects: List all decoded projects
- rebuild_apk: Rebuild a modified project back into an APK
- get_manifest: Read AndroidManifest.xml
- get_app_info: High-level app metadata from manifest + apktool.yml
- get_network_security_config: Parse and analyze network_security_config.xml
- get_exported_components: Find exported activities/services/receivers/providers
- get_permissions: Extract and categorize permissions
- search_smali: Regex search across smali bytecode
- search_resources: Regex search across resource XML files
- find_strings: Extract interesting strings from resources and smali
- find_native_libs: List native libraries (.so files) and their architectures
- find_assets: List all files in the assets/ directory
- find_receivers_with_actions: Map broadcast receivers to their intent actions
- find_content_providers: Detailed content provider analysis (URIs, permissions, path-permissions)
- find_smali_crypto: Detect crypto API usage in smali bytecode
- find_smali_network: Detect network/HTTP operations in smali
- find_smali_dynamic_code: Detect dynamic code loading (DexClassLoader, reflection)
- patch_smali: Apply a text replacement patch to a smali file
- read_file: Read any file from the decoded project
- list_directory: List files/dirs within the decoded project

Logging:
- Default log level is INFO
- For detailed logs, run with: LOG_LEVEL=3 python -m src.server
- Log levels: 0=ERROR, 1=WARN, 2=INFO, 3=DEBUG
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .apktool import (
    ApktoolError,
    run_apktool,
    list_projects as _list_projects,
    resolve_project,
    get_project_dir,
    get_output_root,
    parse_manifest,
    parse_apktool_yml,
    search_smali,
    search_resources,
    _android_ns,
)
from .log_utils import log, LogLevel

# ========== Tool Descriptions ==========

DECODE_APK_DESCRIPTION = (
    "Decodes an Android APK file using apktool into smali bytecode and decoded resources. "
    "This is the first step — run this before any analysis. "
    "Unlike JADX (which produces Java), apktool produces smali (Dalvik disassembly) and "
    "fully decoded resources (XML, 9-patch PNGs, etc.) that can be modified and rebuilt. "
    "Provide the full local path to the APK file."
)

LIST_PROJECTS_DESCRIPTION = (
    "Lists all previously decoded APK projects available for analysis. "
    "Returns project names and paths."
)

REBUILD_APK_DESCRIPTION = (
    "Rebuilds a decoded project back into an APK file using apktool. "
    "Use this after modifying smali code, resources, or the manifest. "
    "The rebuilt APK will need to be signed before installation. "
    "Returns the path to the rebuilt APK."
)

GET_MANIFEST_DESCRIPTION = (
    "Returns the full decoded AndroidManifest.xml from the project. "
    "Apktool decodes the binary XML back to human-readable format, "
    "making all attributes, permissions, and components visible."
)

GET_APP_INFO_DESCRIPTION = (
    "Returns high-level app metadata from the manifest and apktool.yml: "
    "package name, version, SDK versions, debuggable/allowBackup flags, "
    "component counts, and security warnings."
)

GET_NETWORK_SECURITY_CONFIG_DESCRIPTION = (
    "Parses and analyzes the network_security_config.xml file. "
    "Shows trust anchors, certificate pinning, cleartext traffic rules, "
    "and domain-specific overrides. "
    "Flags misconfigurations: user certs trusted in production, cleartext allowed, "
    "missing certificate pins, debug overrides left enabled."
)

GET_EXPORTED_COMPONENTS_DESCRIPTION = (
    "Finds all exported components (activities, services, receivers, content providers). "
    "Exported components are accessible to other apps and are primary attack surface. "
    "Includes intent filters, permissions, and implicit export detection."
)

GET_PERMISSIONS_DESCRIPTION = (
    "Extracts all permissions — requested (uses-permission) and custom-defined (permission). "
    "Highlights dangerous permissions and weak custom permission protection levels."
)

SEARCH_SMALI_DESCRIPTION = (
    "Searches smali bytecode files using regex patterns. "
    "Smali is the disassembled Dalvik bytecode — more reliable than decompiled Java "
    "for finding actual method calls, string references, and API usage. "
    "Supports case-insensitive search and file glob filtering."
)

SEARCH_RESOURCES_DESCRIPTION = (
    "Searches decoded resource files (XML, etc.) using regex patterns. "
    "Useful for finding hardcoded values in layouts, strings, preferences, "
    "and other resource files that apktool decodes."
)

FIND_STRINGS_DESCRIPTION = (
    "Extracts interesting strings from res/values/strings.xml and smali code. "
    "Finds URLs, API endpoints, error messages, keys, and other valuable strings. "
    "Strings in resources are the decoded human-readable values."
)

FIND_NATIVE_LIBS_DESCRIPTION = (
    "Lists all native libraries (.so files) in the APK with their architectures. "
    "Shows which ABIs are supported (arm64-v8a, armeabi-v7a, x86, etc.). "
    "Native libs are targets for binary analysis and reverse engineering."
)

FIND_ASSETS_DESCRIPTION = (
    "Lists all files in the assets/ directory with sizes. "
    "Assets can contain configuration files, embedded databases, JavaScript, "
    "HTML, certificates, and other interesting files for analysis."
)

FIND_RECEIVERS_WITH_ACTIONS_DESCRIPTION = (
    "Maps broadcast receivers to their registered intent actions. "
    "Shows which broadcasts each receiver listens for, whether exported, "
    "and required permissions. Useful for finding receivers that can be triggered externally."
)

FIND_CONTENT_PROVIDERS_DESCRIPTION = (
    "Detailed content provider analysis: authorities, URIs, permissions, "
    "path-permissions, grantUriPermissions. "
    "Content providers are a major attack surface for data leaks and SQL injection."
)

FIND_SMALI_CRYPTO_DESCRIPTION = (
    "Detects cryptographic API usage in smali bytecode. "
    "More reliable than source-level analysis — finds actual Cipher, MessageDigest, "
    "KeyGenerator, SecureRandom, and TrustManager invocations at the bytecode level."
)

FIND_SMALI_NETWORK_DESCRIPTION = (
    "Detects network and HTTP operations in smali bytecode. "
    "Finds HttpURLConnection, OkHttp, Retrofit, Volley, WebView.loadUrl, "
    "Socket, and SSL-related calls."
)

FIND_SMALI_DYNAMIC_CODE_DESCRIPTION = (
    "Detects dynamic code loading and reflection in smali bytecode. "
    "Finds DexClassLoader, PathClassLoader, Runtime.exec, ProcessBuilder, "
    "Class.forName, Method.invoke, and native method declarations. "
    "Dynamic code loading can indicate packed/obfuscated malware or plugin architectures."
)

PATCH_SMALI_DESCRIPTION = (
    "Applies a text replacement patch to a specific smali file. "
    "Provide the file path, the old text to find, and the new text to replace it with. "
    "Use this to modify app behavior before rebuilding: bypass checks, "
    "enable logging, change endpoints, etc. "
    "WARNING: Only modifies the decoded project, not the original APK."
)

READ_FILE_DESCRIPTION = (
    "Reads any file from the decoded project directory. "
    "Provide the project name and relative file path. "
    "Use list_directory or search tools to find file paths first."
)

LIST_DIRECTORY_DESCRIPTION = (
    "Lists files and directories within a decoded project. "
    "Provide a relative path within the project (empty for project root). "
    "Shows file types and sizes."
)

# ========== Server Setup ==========

mcp = FastMCP("Apktool MCP Server")

# ========== Smali Pattern Definitions ==========

SMALI_CRYPTO_PATTERNS = {
    "Cipher.getInstance": r'Ljavax/crypto/Cipher;->getInstance',
    "MessageDigest": r'Ljava/security/MessageDigest;->getInstance',
    "KeyGenerator": r'Ljavax/crypto/KeyGenerator;->getInstance',
    "SecretKeySpec": r'Ljavax/crypto/spec/SecretKeySpec;-><init>',
    "IvParameterSpec": r'Ljavax/crypto/spec/IvParameterSpec;-><init>',
    "SecureRandom": r'Ljava/security/SecureRandom;',
    "KeyPairGenerator": r'Ljava/security/KeyPairGenerator;->getInstance',
    "TrustManager": r'Ljavax/net/ssl/TrustManager',
    "X509TrustManager": r'Ljavax/net/ssl/X509TrustManager',
    "HostnameVerifier": r'Ljavax/net/ssl/HostnameVerifier',
    "SSLContext": r'Ljavax/net/ssl/SSLContext;->getInstance',
    "KeyStore": r'Ljava/security/KeyStore;->getInstance',
    "Mac.getInstance": r'Ljavax/crypto/Mac;->getInstance',
}

SMALI_NETWORK_PATTERNS = {
    "HttpURLConnection": r'Ljava/net/HttpURLConnection',
    "HttpsURLConnection": r'Ljavax/net/ssl/HttpsURLConnection',
    "OkHttpClient": r'Lokhttp3/OkHttpClient',
    "Retrofit": r'Lretrofit2/Retrofit',
    "Volley": r'Lcom/android/volley/',
    "WebView.loadUrl": r'Landroid/webkit/WebView;->loadUrl',
    "WebView.postUrl": r'Landroid/webkit/WebView;->postUrl',
    "URL.openConnection": r'Ljava/net/URL;->openConnection',
    "Socket": r'Ljava/net/Socket;-><init>',
    "SSLSocket": r'Ljavax/net/ssl/SSLSocket',
    "CookieManager": r'Ljava/net/CookieManager',
    "WebSocketClient": r'Lokhttp3/WebSocket',
}

SMALI_DYNAMIC_CODE_PATTERNS = {
    "DexClassLoader": r'Ldalvik/system/DexClassLoader',
    "PathClassLoader": r'Ldalvik/system/PathClassLoader',
    "InMemoryDexClassLoader": r'Ldalvik/system/InMemoryDexClassLoader',
    "Runtime.exec": r'Ljava/lang/Runtime;->exec',
    "ProcessBuilder": r'Ljava/lang/ProcessBuilder;-><init>',
    "Class.forName": r'Ljava/lang/Class;->forName',
    "Method.invoke": r'Ljava/lang/reflect/Method;->invoke',
    "Field.get/set": r'Ljava/lang/reflect/Field;->(?:get|set)',
    "Constructor.newInstance": r'Ljava/lang/reflect/Constructor;->newInstance',
    "Native Method": r'\.method .* native ',
    "System.loadLibrary": r'Ljava/lang/System;->loadLibrary',
    "System.load": r'Ljava/lang/System;->load\b',
}


# ========== Tools ==========

@mcp.tool(description=DECODE_APK_DESCRIPTION)
async def decode_apk(
    apkPath: str,
    projectName: str | None = None,
    noResources: bool = False,
    noSources: bool = False,
    forceOverwrite: bool = False,
) -> str:
    """Decodes an APK file using apktool."""
    apk = apkPath.strip()
    if not apk:
        raise ApktoolError("APK path must not be empty")

    apk_path = Path(apk)
    if not apk_path.exists():
        raise ApktoolError(f"APK file not found: {apk}")

    name = projectName or apk_path.stem
    name = re.sub(r"[^\w.\-]", "_", name)
    output_dir = get_project_dir(name)

    log(LogLevel.INFO, f"Decoding APK: {apk} -> {output_dir}")

    args = ["d", apk, "-o", str(output_dir)]
    if noResources:
        args.append("-r")
    if noSources:
        args.append("-s")
    if forceOverwrite:
        args.append("-f")

    try:
        stdout, stderr = await run_apktool(args)
        log(LogLevel.INFO, f"Decode complete: {name}")

        # Summarize contents
        smali_count = sum(1 for _ in output_dir.rglob("*.smali"))
        xml_count = sum(1 for _ in output_dir.rglob("*.xml"))
        so_count = sum(1 for _ in output_dir.rglob("*.so"))
        has_assets = (output_dir / "assets").exists()

        return (
            f"Decode successful.\n"
            f"Project: {name}\n"
            f"Output: {output_dir}\n"
            f"Files: {smali_count} smali, {xml_count} XML, {so_count} native libs\n"
            f"Assets: {'yes' if has_assets else 'no'}\n"
            f"{stderr.strip() if stderr.strip() else ''}"
        ).strip()

    except ApktoolError:
        raise
    except Exception as e:
        log(LogLevel.ERROR, f"Decode failed: {e}")
        raise ApktoolError(f"Decode failed: {e}") from e


@mcp.tool(description=LIST_PROJECTS_DESCRIPTION)
async def list_decoded_projects() -> str:
    """Lists all decoded projects."""
    log(LogLevel.INFO, "Listing decoded projects")
    projects = _list_projects()
    if not projects:
        return "No decoded projects found. Use decode_apk to decode an APK first."
    return json.dumps(projects, indent=2)


@mcp.tool(description=REBUILD_APK_DESCRIPTION)
async def rebuild_apk(
    projectName: str,
    outputPath: str | None = None,
    useAapt2: bool = True,
) -> str:
    """Rebuilds a decoded project back into an APK."""
    log(LogLevel.INFO, f"Rebuilding APK from project: {projectName}")
    proj_dir = resolve_project(projectName)

    args = ["b", str(proj_dir)]
    if outputPath:
        args.extend(["-o", outputPath.strip()])
    if useAapt2:
        args.append("--use-aapt2")

    try:
        stdout, stderr = await run_apktool(args)

        # Find the output APK
        if outputPath:
            built_apk = outputPath.strip()
        else:
            built_apk = str(proj_dir / "dist" / f"{projectName}.apk")

        result = f"Rebuild successful.\nAPK: {built_apk}\n"
        result += "NOTE: The rebuilt APK is unsigned. Sign it with apksigner or jarsigner before installing.\n"
        if stderr.strip():
            result += f"\n{stderr.strip()}"
        return result

    except ApktoolError:
        raise
    except Exception as e:
        log(LogLevel.ERROR, f"Rebuild failed: {e}")
        raise ApktoolError(f"Rebuild failed: {e}") from e


@mcp.tool(description=GET_MANIFEST_DESCRIPTION)
async def get_manifest(projectName: str) -> str:
    """Returns the full AndroidManifest.xml content."""
    log(LogLevel.INFO, f"Reading manifest for: {projectName}")
    proj_dir = resolve_project(projectName)
    manifest_path = proj_dir / "AndroidManifest.xml"
    if not manifest_path.exists():
        raise ApktoolError(f"AndroidManifest.xml not found in project '{projectName}'")
    return manifest_path.read_text(encoding="utf-8", errors="replace")


@mcp.tool(description=GET_APP_INFO_DESCRIPTION)
async def get_app_info(projectName: str) -> str:
    """Returns high-level app metadata."""
    log(LogLevel.INFO, f"Getting app info for: {projectName}")
    root = parse_manifest(projectName)
    ns = _android_ns

    package = root.get("package", "unknown")
    version_code = root.get(ns("versionCode"), "unknown")
    version_name = root.get(ns("versionName"), "unknown")

    uses_sdk = root.find("uses-sdk")
    min_sdk = uses_sdk.get(ns("minSdkVersion"), "?") if uses_sdk is not None else "?"
    target_sdk = uses_sdk.get(ns("targetSdkVersion"), "?") if uses_sdk is not None else "?"

    app = root.find("application")
    debuggable = "false"
    allow_backup = "true"
    nsc = ""
    cleartext = ""

    if app is not None:
        debuggable = app.get(ns("debuggable"), "false")
        allow_backup = app.get(ns("allowBackup"), "true")
        nsc = app.get(ns("networkSecurityConfig"), "")
        cleartext = app.get(ns("usesCleartextTraffic"), "")

    # Component counts
    comp_counts = {}
    for tag in ("activity", "service", "receiver", "provider"):
        comp_counts[tag] = len(list(root.iter(tag))) if app is not None else 0

    perm_count = sum(1 for _ in root.iter("uses-permission"))

    # apktool.yml info
    yml_info = {}
    try:
        yml_info = parse_apktool_yml(projectName)
    except ApktoolError:
        pass

    # Native libs
    proj_dir = resolve_project(projectName)
    lib_dir = proj_dir / "lib"
    arches = []
    if lib_dir.exists():
        arches = [d.name for d in lib_dir.iterdir() if d.is_dir()]

    info = {
        "package": package,
        "versionCode": version_code,
        "versionName": version_name,
        "minSdkVersion": min_sdk,
        "targetSdkVersion": target_sdk,
        "debuggable": debuggable,
        "allowBackup": allow_backup,
        "networkSecurityConfig": nsc or "not set",
        "usesCleartextTraffic": cleartext or "not set",
        "components": comp_counts,
        "requestedPermissions": perm_count,
        "nativeArchitectures": arches,
        "apktoolVersion": yml_info.get("version", "unknown"),
    }

    warnings: list[str] = []
    if debuggable == "true":
        warnings.append("APP IS DEBUGGABLE — critical in production")
    if allow_backup == "true":
        warnings.append("allowBackup=true — data extractable via adb backup")
    if not nsc:
        warnings.append("No networkSecurityConfig defined")
    if cleartext == "true":
        warnings.append("usesCleartextTraffic=true — allows HTTP")
    if min_sdk.isdigit() and int(min_sdk) < 23:
        warnings.append(f"minSdkVersion={min_sdk} — runtime permissions not enforced below 23")
    if min_sdk.isdigit() and int(min_sdk) < 17:
        warnings.append(f"minSdkVersion={min_sdk} — vulnerable to fragment injection (< 17)")

    if warnings:
        info["securityWarnings"] = warnings

    return json.dumps(info, indent=2)


@mcp.tool(description=GET_NETWORK_SECURITY_CONFIG_DESCRIPTION)
async def get_network_security_config(projectName: str) -> str:
    """Parses and analyzes network_security_config.xml."""
    log(LogLevel.INFO, f"Analyzing network security config for: {projectName}")
    proj_dir = resolve_project(projectName)

    # Find the file — could be in res/xml/
    nsc_path = None
    for candidate in [
        proj_dir / "res" / "xml" / "network_security_config.xml",
        proj_dir / "res" / "xml" / "network_config.xml",
    ]:
        if candidate.exists():
            nsc_path = candidate
            break

    if not nsc_path:
        # Check manifest for the reference
        root = parse_manifest(projectName)
        app = root.find("application")
        ns = _android_ns
        nsc_ref = app.get(ns("networkSecurityConfig"), "") if app is not None else ""
        if not nsc_ref:
            return "No network_security_config.xml found and none referenced in manifest."
        return f"Manifest references networkSecurityConfig={nsc_ref} but the file was not found in res/xml/."

    raw_xml = nsc_path.read_text(encoding="utf-8", errors="replace")

    try:
        tree = ET.parse(nsc_path)
        nsc_root = tree.getroot()
    except ET.ParseError as e:
        return f"Failed to parse network_security_config.xml: {e}\n\nRaw content:\n{raw_xml}"

    analysis: dict = {"rawXml": raw_xml, "findings": []}
    warnings: list[str] = []

    # Base config
    base = nsc_root.find("base-config")
    if base is not None:
        cleartext = base.get("cleartextTrafficPermitted", "")
        if cleartext == "true":
            warnings.append("base-config allows cleartext traffic globally")
        trust_anchors = base.find("trust-anchors")
        if trust_anchors is not None:
            for cert in trust_anchors.iter("certificates"):
                src = cert.get("src", "")
                if src == "user":
                    warnings.append("base-config trusts user-installed certificates — MitM possible without root")

    # Debug overrides
    debug = nsc_root.find("debug-overrides")
    if debug is not None:
        warnings.append("debug-overrides section present — verify it's not active in production")
        trust_anchors = debug.find("trust-anchors")
        if trust_anchors is not None:
            for cert in trust_anchors.iter("certificates"):
                src = cert.get("src", "")
                if src == "user":
                    warnings.append("debug-overrides trusts user certificates")

    # Domain configs
    domains: list[dict] = []
    for dc in nsc_root.iter("domain-config"):
        cleartext = dc.get("cleartextTrafficPermitted", "")
        domain_names = [d.text for d in dc.iter("domain") if d.text]
        include_subdomains = [d.get("includeSubdomains", "false") for d in dc.iter("domain")]

        pins: list[dict] = []
        pin_set = dc.find("pin-set")
        if pin_set is not None:
            expiration = pin_set.get("expiration", "")
            for pin in pin_set.iter("pin"):
                digest = pin.get("digest", "")
                value = pin.text or ""
                pins.append({"digest": digest, "value": value})
            if expiration:
                pins_info = {"expiration": expiration, "pins": pins}
            else:
                pins_info = {"pins": pins}
                warnings.append(f"Pin-set for {domain_names} has no expiration — pins may become stale")

        dc_info = {
            "domains": domain_names,
            "includeSubdomains": include_subdomains,
            "cleartextTrafficPermitted": cleartext,
        }
        if pins:
            dc_info["certificatePinning"] = pins_info
        else:
            if domain_names:
                warnings.append(f"No certificate pinning for domains: {domain_names}")

        # Trust anchors in domain config
        ta = dc.find("trust-anchors")
        if ta is not None:
            certs = [c.get("src", "") for c in ta.iter("certificates")]
            dc_info["trustAnchors"] = certs
            if "user" in certs:
                warnings.append(f"Domain config for {domain_names} trusts user certificates")

        if cleartext == "true":
            warnings.append(f"Cleartext traffic allowed for domains: {domain_names}")

        domains.append(dc_info)

    analysis["domainConfigs"] = domains
    analysis["securityWarnings"] = warnings

    return json.dumps(analysis, indent=2)


@mcp.tool(description=GET_EXPORTED_COMPONENTS_DESCRIPTION)
async def get_exported_components(projectName: str) -> str:
    """Finds all exported components."""
    log(LogLevel.INFO, f"Finding exported components for: {projectName}")
    root = parse_manifest(projectName)
    ns = _android_ns

    app = root.find("application")
    if app is None:
        return "No <application> element found in manifest."

    exported: dict[str, list[dict]] = {
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }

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
            exp = elem.get(ns("exported"), "unspecified")
            perm = elem.get(ns("permission"), "")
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

            is_exported = exp == "true"
            has_filters = bool(intent_filters)
            if is_exported or (exp == "unspecified" and has_filters):
                component = {"name": name, "exported": exp, "enabled": enabled}
                if perm:
                    component["permission"] = perm
                if intent_filters:
                    component["intentFilters"] = intent_filters
                if tag == "provider":
                    auth = elem.get(ns("authorities"), "")
                    if auth:
                        component["authorities"] = auth
                    grant = elem.get(ns("grantUriPermissions"), "")
                    if grant:
                        component["grantUriPermissions"] = grant
                exported[key].append(component)

    total = sum(len(v) for v in exported.values())
    if not total:
        return "No exported components found."
    return f"Found {total} exported component(s):\n\n" + json.dumps(exported, indent=2)


@mcp.tool(description=GET_PERMISSIONS_DESCRIPTION)
async def get_permissions(projectName: str) -> str:
    """Extracts all permissions from the manifest."""
    log(LogLevel.INFO, f"Extracting permissions for: {projectName}")
    root = parse_manifest(projectName)
    ns = _android_ns

    requested = []
    for perm in root.iter("uses-permission"):
        name = perm.get(ns("name"), "")
        max_sdk = perm.get(ns("maxSdkVersion"), "")
        entry = {"name": name}
        if max_sdk:
            entry["maxSdkVersion"] = max_sdk
        requested.append(entry)

    defined = []
    for perm in root.iter("permission"):
        name = perm.get(ns("name"), "")
        protection = perm.get(ns("protectionLevel"), "normal")
        defined.append({"name": name, "protectionLevel": protection})

    DANGEROUS = {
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
        "android.permission.POST_NOTIFICATIONS",
    }

    dangerous = [p for p in requested if p["name"] in DANGEROUS]
    weak_custom = [p for p in defined if p["protectionLevel"] in ("normal", "dangerous")]

    return json.dumps({
        "requestedPermissions": requested,
        "customPermissions": defined,
        "dangerousPermissions": dangerous,
        "weakCustomPermissions": weak_custom,
    }, indent=2)


@mcp.tool(description=SEARCH_SMALI_DESCRIPTION)
async def search_smali_code(
    projectName: str,
    pattern: str,
    fileGlob: str = "*.smali",
    caseInsensitive: bool = False,
    maxResults: int = 200,
) -> str:
    """Searches smali bytecode using regex."""
    log(LogLevel.INFO, f"Searching smali in {projectName}: {pattern}")
    results = await search_smali(projectName, pattern, fileGlob, caseInsensitive, maxResults)
    if not results:
        return f"No matches found for pattern: {pattern}"
    return f"Found {len(results)} match(es):\n\n" + json.dumps(results, indent=2)


@mcp.tool(description=SEARCH_RESOURCES_DESCRIPTION)
async def search_resource_files(
    projectName: str,
    pattern: str,
    fileGlob: str = "*.xml",
    caseInsensitive: bool = False,
    maxResults: int = 200,
) -> str:
    """Searches decoded resource files using regex."""
    log(LogLevel.INFO, f"Searching resources in {projectName}: {pattern}")
    results = await search_resources(projectName, pattern, fileGlob, caseInsensitive, maxResults)
    if not results:
        return f"No matches found for pattern: {pattern}"
    return f"Found {len(results)} match(es):\n\n" + json.dumps(results, indent=2)


@mcp.tool(description=FIND_STRINGS_DESCRIPTION)
async def find_strings(
    projectName: str,
    filterPattern: str | None = None,
    maxResults: int = 300,
) -> str:
    """Extracts interesting strings from resources and smali."""
    log(LogLevel.INFO, f"Extracting strings from: {projectName}")
    proj_dir = resolve_project(projectName)

    strings: dict[str, list[dict]] = {"resourceStrings": [], "smaliStrings": []}

    # 1. Parse strings.xml files
    res_dir = proj_dir / "res"
    if res_dir.exists():
        for strings_xml in res_dir.rglob("strings.xml"):
            try:
                tree = ET.parse(strings_xml)
                for elem in tree.getroot().iter("string"):
                    name = elem.get("name", "")
                    value = elem.text or ""
                    if filterPattern and not re.search(filterPattern, f"{name} {value}", re.IGNORECASE):
                        continue
                    # Flag interesting strings
                    is_interesting = any(kw in value.lower() or kw in name.lower() for kw in [
                        "http", "api", "key", "secret", "token", "password", "url", "endpoint",
                        "server", "host", "base_url", "auth", "credential",
                    ])
                    if filterPattern or is_interesting:
                        rel = str(strings_xml.relative_to(proj_dir))
                        strings["resourceStrings"].append({
                            "file": rel, "name": name, "value": value,
                        })
                        if len(strings["resourceStrings"]) >= maxResults:
                            break
            except ET.ParseError:
                continue

    # 2. Extract const-string from smali
    smali_pattern = r'const-string(?:/jumbo)?\s+\w+,\s*"([^"]*)"'
    if filterPattern:
        smali_pattern = r'const-string(?:/jumbo)?\s+\w+,\s*"([^"]*' + filterPattern + r'[^"]*)"'

    smali_results = await search_smali(
        projectName,
        smali_pattern,
        max_results=maxResults,
    )
    strings["smaliStrings"] = smali_results

    total = len(strings["resourceStrings"]) + len(strings["smaliStrings"])
    if not total:
        return "No interesting strings found."
    return f"Found {total} string(s):\n\n" + json.dumps(strings, indent=2)


@mcp.tool(description=FIND_NATIVE_LIBS_DESCRIPTION)
async def find_native_libs(projectName: str) -> str:
    """Lists native libraries with architectures."""
    log(LogLevel.INFO, f"Listing native libs for: {projectName}")
    proj_dir = resolve_project(projectName)
    lib_dir = proj_dir / "lib"

    if not lib_dir.exists():
        return "No lib/ directory found — app may not contain native libraries."

    libs: dict[str, list[dict]] = {}
    for arch_dir in sorted(lib_dir.iterdir()):
        if not arch_dir.is_dir():
            continue
        arch = arch_dir.name
        files = []
        for so_file in sorted(arch_dir.rglob("*.so")):
            size = so_file.stat().st_size
            files.append({
                "name": so_file.name,
                "size": f"{size / 1024:.1f} KB" if size < 1024 * 1024 else f"{size / (1024*1024):.1f} MB",
                "path": str(so_file.relative_to(proj_dir)),
            })
        libs[arch] = files

    if not libs:
        return "lib/ directory exists but contains no .so files."

    total = sum(len(v) for v in libs.values())
    return f"Found {total} native library/ies across {len(libs)} architecture(s):\n\n" + json.dumps(libs, indent=2)


@mcp.tool(description=FIND_ASSETS_DESCRIPTION)
async def find_assets(projectName: str) -> str:
    """Lists files in the assets/ directory."""
    log(LogLevel.INFO, f"Listing assets for: {projectName}")
    proj_dir = resolve_project(projectName)
    assets_dir = proj_dir / "assets"

    if not assets_dir.exists():
        return "No assets/ directory found."

    assets: list[dict] = []
    for f in sorted(assets_dir.rglob("*")):
        if not f.is_file():
            continue
        size = f.stat().st_size
        rel = str(f.relative_to(proj_dir))
        assets.append({
            "path": rel,
            "size": f"{size / 1024:.1f} KB" if size < 1024 * 1024 else f"{size / (1024*1024):.1f} MB",
            "extension": f.suffix,
        })

    if not assets:
        return "assets/ directory exists but is empty."

    # Highlight interesting file types
    interesting = [a for a in assets if a["extension"] in (
        ".db", ".sqlite", ".json", ".js", ".html", ".htm", ".pem", ".cer", ".crt",
        ".key", ".p12", ".pfx", ".jks", ".bks", ".xml", ".conf", ".cfg", ".properties",
        ".so", ".dex",
    )]

    result = f"Found {len(assets)} file(s) in assets/.\n"
    if interesting:
        result += f"\nInteresting files ({len(interesting)}):\n"
        for a in interesting:
            result += f"  {a['path']} ({a['size']})\n"
        result += "\n"

    result += json.dumps(assets, indent=2)
    return result


@mcp.tool(description=FIND_RECEIVERS_WITH_ACTIONS_DESCRIPTION)
async def find_receivers_with_actions(projectName: str) -> str:
    """Maps broadcast receivers to their intent actions."""
    log(LogLevel.INFO, f"Mapping receivers for: {projectName}")
    root = parse_manifest(projectName)
    ns = _android_ns

    app = root.find("application")
    if app is None:
        return "No <application> element found."

    receivers: list[dict] = []
    for recv in app.iter("receiver"):
        name = recv.get(ns("name"), "")
        exported = recv.get(ns("exported"), "unspecified")
        permission = recv.get(ns("permission"), "")
        enabled = recv.get(ns("enabled"), "true")

        actions = []
        for if_elem in recv.iter("intent-filter"):
            for action in if_elem.iter("action"):
                actions.append(action.get(ns("name"), ""))

        entry = {
            "name": name,
            "exported": exported,
            "enabled": enabled,
            "actions": actions,
        }
        if permission:
            entry["permission"] = permission

        receivers.append(entry)

    if not receivers:
        return "No broadcast receivers found."

    externally_triggerable = [r for r in receivers if r["exported"] == "true" or
                              (r["exported"] == "unspecified" and r["actions"])]

    result = f"Found {len(receivers)} receiver(s), {len(externally_triggerable)} externally triggerable:\n\n"
    result += json.dumps({"allReceivers": receivers, "externallyTriggerable": externally_triggerable}, indent=2)
    return result


@mcp.tool(description=FIND_CONTENT_PROVIDERS_DESCRIPTION)
async def find_content_providers(projectName: str) -> str:
    """Detailed content provider analysis."""
    log(LogLevel.INFO, f"Analyzing content providers for: {projectName}")
    root = parse_manifest(projectName)
    ns = _android_ns

    app = root.find("application")
    if app is None:
        return "No <application> element found."

    providers: list[dict] = []
    for prov in app.iter("provider"):
        name = prov.get(ns("name"), "")
        exported = prov.get(ns("exported"), "unspecified")
        authorities = prov.get(ns("authorities"), "")
        read_perm = prov.get(ns("readPermission"), "")
        write_perm = prov.get(ns("writePermission"), "")
        permission = prov.get(ns("permission"), "")
        grant_uri = prov.get(ns("grantUriPermissions"), "false")

        # Path permissions
        path_perms = []
        for pp in prov.iter("path-permission"):
            path_perms.append({
                "path": pp.get(ns("path"), ""),
                "pathPrefix": pp.get(ns("pathPrefix"), ""),
                "pathPattern": pp.get(ns("pathPattern"), ""),
                "readPermission": pp.get(ns("readPermission"), ""),
                "writePermission": pp.get(ns("writePermission"), ""),
            })

        entry = {
            "name": name,
            "exported": exported,
            "authorities": authorities,
            "grantUriPermissions": grant_uri,
        }
        if permission:
            entry["permission"] = permission
        if read_perm:
            entry["readPermission"] = read_perm
        if write_perm:
            entry["writePermission"] = write_perm
        if path_perms:
            entry["pathPermissions"] = path_perms

        # Security analysis
        warnings = []
        is_exported = exported == "true"
        if is_exported and not permission and not read_perm and not write_perm:
            warnings.append("EXPORTED with NO permissions — any app can read/write")
        if grant_uri == "true":
            warnings.append("grantUriPermissions=true — URI permissions can be granted dynamically")
        if is_exported and grant_uri == "true" and not permission:
            warnings.append("CRITICAL: Exported + grantUriPermissions + no permission = full access")
        if warnings:
            entry["securityWarnings"] = warnings

        providers.append(entry)

    if not providers:
        return "No content providers found."

    return f"Found {len(providers)} content provider(s):\n\n" + json.dumps(providers, indent=2)


@mcp.tool(description=FIND_SMALI_CRYPTO_DESCRIPTION)
async def find_smali_crypto(projectName: str, maxResults: int = 100) -> str:
    """Detects crypto API usage in smali."""
    log(LogLevel.INFO, f"Scanning smali for crypto in: {projectName}")
    return await _run_smali_scan(projectName, SMALI_CRYPTO_PATTERNS, "crypto API usage", maxResults)


@mcp.tool(description=FIND_SMALI_NETWORK_DESCRIPTION)
async def find_smali_network(projectName: str, maxResults: int = 100) -> str:
    """Detects network operations in smali."""
    log(LogLevel.INFO, f"Scanning smali for network calls in: {projectName}")
    return await _run_smali_scan(projectName, SMALI_NETWORK_PATTERNS, "network operation", maxResults)


@mcp.tool(description=FIND_SMALI_DYNAMIC_CODE_DESCRIPTION)
async def find_smali_dynamic_code(projectName: str, maxResults: int = 100) -> str:
    """Detects dynamic code loading and reflection in smali."""
    log(LogLevel.INFO, f"Scanning smali for dynamic code loading in: {projectName}")
    return await _run_smali_scan(projectName, SMALI_DYNAMIC_CODE_PATTERNS, "dynamic code pattern", maxResults)


@mcp.tool(description=PATCH_SMALI_DESCRIPTION)
async def patch_smali(
    projectName: str,
    filePath: str,
    oldText: str,
    newText: str,
) -> str:
    """Applies a text replacement patch to a smali file."""
    log(LogLevel.INFO, f"Patching smali: {projectName}/{filePath}")
    proj_dir = resolve_project(projectName)

    target = (proj_dir / filePath).resolve()
    if not str(target).startswith(str(proj_dir.resolve())):
        raise ApktoolError("Path traversal detected — access denied")
    if not target.exists():
        raise ApktoolError(f"File not found: {filePath}")
    if not target.suffix == ".smali":
        raise ApktoolError("Only .smali files can be patched with this tool")

    content = target.read_text(encoding="utf-8", errors="replace")

    if oldText not in content:
        raise ApktoolError(f"Old text not found in {filePath}. Verify the exact text to replace.")

    count = content.count(oldText)
    new_content = content.replace(oldText, newText)
    target.write_text(new_content, encoding="utf-8")

    log(LogLevel.INFO, f"Patch applied: {count} replacement(s) in {filePath}")
    return f"Patch applied successfully: {count} replacement(s) in {filePath}.\nRemember to rebuild_apk after patching."


@mcp.tool(description=READ_FILE_DESCRIPTION)
async def read_file(
    projectName: str,
    filePath: str,
    startLine: int | None = None,
    endLine: int | None = None,
) -> str:
    """Reads a file from the decoded project."""
    log(LogLevel.INFO, f"Reading: {projectName}/{filePath}")
    proj_dir = resolve_project(projectName)

    target = (proj_dir / filePath).resolve()
    if not str(target).startswith(str(proj_dir.resolve())):
        raise ApktoolError("Path traversal detected — access denied")
    if not target.exists():
        raise ApktoolError(f"File not found: {filePath}")
    if not target.is_file():
        raise ApktoolError(f"Not a file: {filePath}")

    text = target.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    if startLine is not None or endLine is not None:
        start = max((startLine or 1) - 1, 0)
        end = endLine or len(lines)
        lines = lines[start:end]
        numbered = [f"{i + start + 1:6d} | {line}" for i, line in enumerate(lines)]
        return f"File: {filePath} (lines {start + 1}-{start + len(lines)})\n\n" + "\n".join(numbered)

    return f"File: {filePath} ({len(lines)} lines)\n\n" + text


@mcp.tool(description=LIST_DIRECTORY_DESCRIPTION)
async def list_directory(
    projectName: str,
    relativePath: str = "",
) -> str:
    """Lists files/dirs within the decoded project."""
    log(LogLevel.INFO, f"Listing: {projectName}/{relativePath}")
    proj_dir = resolve_project(projectName)

    target = (proj_dir / relativePath).resolve() if relativePath else proj_dir.resolve()
    if not str(target).startswith(str(proj_dir.resolve())):
        raise ApktoolError("Path traversal detected — access denied")
    if not target.exists():
        raise ApktoolError(f"Path not found: {relativePath}")
    if not target.is_dir():
        raise ApktoolError(f"Not a directory: {relativePath}")

    entries: list[dict] = []
    for item in sorted(target.iterdir()):
        rel = str(item.relative_to(proj_dir))
        if item.is_dir():
            child_count = sum(1 for _ in item.iterdir())
            entries.append({"name": item.name, "type": "dir", "path": rel, "children": child_count})
        else:
            size = item.stat().st_size
            entries.append({
                "name": item.name,
                "type": "file",
                "path": rel,
                "size": f"{size / 1024:.1f} KB" if size < 1024 * 1024 else f"{size / (1024*1024):.1f} MB",
            })

    return json.dumps(entries, indent=2)


# ========== Helpers ==========

async def _run_smali_scan(
    project_name: str,
    patterns: dict[str, str],
    label: str,
    max_results: int,
) -> str:
    """Run a set of regex patterns against smali code."""
    all_findings: dict[str, list[dict]] = {}
    total = 0

    for category, pattern in patterns.items():
        results = await search_smali(project_name, pattern, max_results=max_results)
        if results:
            all_findings[category] = results
            total += len(results)

    if not all_findings:
        return f"No {label}s detected in smali."

    return f"Found {total} {label}(s) across {len(all_findings)} categories:\n\n" + json.dumps(all_findings, indent=2)


# ========== Server Startup ==========

def main() -> None:
    log(LogLevel.INFO, "Starting Apktool MCP Server...")
    log(LogLevel.INFO, f"Output directory: {get_output_root()}")
    log(LogLevel.INFO, f"Current log level: {LogLevel(min(int(os.environ.get('LOG_LEVEL', LogLevel.INFO.value)), LogLevel.DEBUG.value)).name}")

    try:
        apktool_bin = os.environ.get("APKTOOL_PATH", "apktool")
        result = subprocess.run([apktool_bin, "--version"], capture_output=True, text=True, timeout=5)
        version = result.stdout.strip() or result.stderr.strip()
        log(LogLevel.INFO, f"Apktool detected: {version}")
    except Exception:
        log(LogLevel.WARN, "Apktool not found. Set APKTOOL_PATH env var or ensure 'apktool' is in PATH.")

    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
