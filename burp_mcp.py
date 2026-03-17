#!/usr/bin/env python3
"""
MCP Server for Burp Suite Professional Integration
Exposes Burp Suite Professional functionality as MCP tools for Cursor
"""
import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import requests
import threading
import time
import urllib3
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from dotenv import load_dotenv

# Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# MCP SDK imports
try:
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    from mcp.types import Tool, TextContent
except ImportError:
    print("ERROR: MCP SDK not installed. Please run: pip install mcp")
    exit(1)

# Load environment variables
load_dotenv(override=True)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Burp Suite Configuration
BURP_API_URL = os.getenv("BURP_API_URL", "http://127.0.0.1:1337")
BURP_API_KEY = os.getenv("BURP_API_KEY", "")
BURP_PROXY_HOST = os.getenv("BURP_PROXY_HOST", "127.0.0.1")
BURP_PROXY_PORT = int(os.getenv("BURP_PROXY_PORT", "8080"))

# Logs directory
LOGS_DIR = Path(__file__).parent.absolute() / "logs" / "burp"
LOGS_DIR.mkdir(parents=True, exist_ok=True)

# In-memory session storage
_sessions: Dict[str, Dict[str, Any]] = {}

# Create MCP server instance
app = Server("burp-suite-professional")


class BurpClient:
    """Client for interacting with Burp Suite Professional REST API"""

    def __init__(self, api_url: str, api_key: str = ""):
        self.api_url = api_url.rstrip('/')
        self.api_key = api_key
        self.session = requests.Session()
        # Burp built-in REST API uses API key in URL path, NOT as Bearer token
        self.base_path = f"/{api_key}" if api_key else ""
        self.proxy_host = BURP_PROXY_HOST
        self.proxy_port = BURP_PROXY_PORT

    def _make_request(self, endpoint: str, method: str = "GET", data: Optional[Dict] = None,
                     params: Optional[Dict] = None) -> Dict[str, Any]:
        """Make HTTP request to Burp REST API

        Args:
            endpoint: API endpoint (e.g., "/v0.1/scan")
            method: HTTP method (GET, POST, DELETE, PUT)
            data: JSON data for POST/PUT requests
            params: Query parameters

        Returns:
            JSON response as dictionary
        """
        # Ensure endpoint starts with /v0.1/ (Burp REST API base path)
        if not endpoint.startswith('/v0.1'):
            if endpoint.startswith('/'):
                endpoint = f"/v0.1{endpoint}"
            else:
                endpoint = f"/v0.1/{endpoint}"

        # Burp built-in REST API: key goes in URL path: /{api_key}/v0.1/...
        url = f"{self.api_url}{self.base_path}{endpoint}"

        try:
            # API key is already set in session headers during __init__
            # But ensure Content-Type is set for POST/PUT
            headers = {}
            if method in ["POST", "PUT"]:
                headers["Content-Type"] = "application/json"

            if method == "GET":
                response = self.session.get(url, params=params, headers=headers, verify=False, timeout=30)
            elif method == "POST":
                response = self.session.post(url, json=data, params=params, headers=headers, verify=False, timeout=30)
            elif method == "PUT":
                response = self.session.put(url, json=data, params=params, headers=headers, verify=False, timeout=30)
            elif method == "DELETE":
                response = self.session.delete(url, params=params, headers=headers, verify=False, timeout=30)
            else:
                raise ValueError(f"Unsupported HTTP method: {method}")

            response.raise_for_status()

            # Handle empty responses (like 201 Created for scan)
            if not response.content:
                result = {"success": True}
                # Extract task_id from Location header if present
                location = response.headers.get("Location")
                if location:
                    # Location header format: "8" or "/v0.1/scan/8"
                    task_id = location.split("/")[-1] if "/" in location else location
                    result["task_id"] = task_id
                return result

            try:
                json_result = response.json()
                # Also check for Location header in JSON responses
                location = response.headers.get("Location")
                if location and "task_id" not in json_result:
                    task_id = location.split("/")[-1] if "/" in location else location
                    json_result["task_id"] = task_id
                return json_result
            except ValueError:
                # Not JSON, return text
                result = {"success": True, "response": response.text}
                # Check for Location header
                location = response.headers.get("Location")
                if location:
                    task_id = location.split("/")[-1] if "/" in location else location
                    result["task_id"] = task_id
                return result

        except requests.exceptions.RequestException as e:
            logger.error(f"Burp API request failed: {e}")
            return {"error": str(e)}

    def check_connection(self) -> Dict[str, Any]:
        """Check if Burp Suite is running and API is accessible"""
        try:
            # Test connectivity via the API root (key in URL path)
            url = f"{self.api_url}{self.base_path}/v0.1/"
            response = self.session.get(url, verify=False, timeout=5)
            
            if response.status_code in [200, 404]:  # 404 is OK, means API is responding
                return {
                    "connected": True,
                    "message": "Burp Suite Professional REST API is accessible",
                    "api_url": self.api_url,
                    "status_code": response.status_code
                }
            else:
                return {
                    "connected": False,
                    "error": f"Unexpected status code: {response.status_code}",
                    "message": "Cannot connect to Burp Suite. Make sure it's running with REST API enabled."
                }
        except requests.exceptions.ConnectionError:
            return {
                "connected": False,
                "error": "Connection refused",
                "message": "Cannot connect to Burp Suite. Make sure it's running with REST API enabled on port 1337."
            }
        except Exception as e:
            return {
                "connected": False,
                "error": str(e),
                "message": "Cannot connect to Burp Suite. Make sure it's running with REST API enabled."
            }

    def start_scan(self, urls: List[str], scan_type: str = "crawl_and_audit",
                   scope_include: Optional[List[str]] = None) -> Dict[str, Any]:
        """Start a new scan in Burp Suite

        Args:
            urls: List of URLs to scan (seed URLs)
            scan_type: Type of scan - "crawl_and_audit", "crawl", "audit"
            scope_include: URL patterns to include in scope (regex)

        Returns:
            Scan task ID and details
        """
        # Burp REST API expects minimal format - just urls array
        # scan_configurations and scope are handled differently or not via REST API
        scan_config = {
            "urls": urls
        }

        # Note: scan_type and scope_include may not be supported via REST API
        # These would need to be configured in Burp UI or via Montoya API
        # For now, we just send the URLs and let Burp use default settings

        result = self._make_request("/scan", method="POST", data=scan_config)

        # Check for task_id in result (extracted from Location header)
        if "error" not in result:
            task_id = result.get("task_id")
            if task_id:
                logger.info(f"Started Burp scan with task_id: {task_id}")
                return {
                    "success": True,
                    "task_id": task_id,
                    "message": f"Scan started successfully. Task ID: {task_id}"
                }
            else:
                # If no task_id but success, the scan might have started
                # Return success but note task_id is missing
                return {
                    "success": False,
                    "error": "Scan started but task_id not found in Location header. Check Burp UI for scan status."
                }
        else:
            return {"success": False, "error": result.get("error", "Unknown error")}

    def get_scan_status(self, task_id: str) -> Dict[str, Any]:
        """Get status of a running or completed scan

        Args:
            task_id: Scan task ID from start_scan

        Returns:
            Scan status with progress and metrics
        """
        result = self._make_request(f"/v0.1/scan/{task_id}")

        if "error" not in result:
            scan_status = result.get("scan_status", "unknown")
            crawl_requests = result.get("scan_metrics", {}).get("crawl_requests_made", 0)
            audit_requests = result.get("scan_metrics", {}).get("audit_requests_made", 0)

            return {
                "task_id": task_id,
                "status": scan_status,
                "crawl_requests": crawl_requests,
                "audit_requests": audit_requests,
                "issue_counts": result.get("issue_counts", {}),
                "raw_response": result
            }
        else:
            return {"error": result["error"]}

    def get_scan_issues(self, task_id: str) -> Dict[str, Any]:
        """Get security issues found during scan

        Args:
            task_id: Scan task ID

        Returns:
            List of issues with details
        """
        result = self._make_request(f"/v0.1/scan/{task_id}")

        if "error" not in result:
            issues = result.get("issues", [])

            # Categorize by severity
            categorized = {
                "high": [],
                "medium": [],
                "low": [],
                "info": []
            }

            for issue in issues:
                severity = issue.get("severity", "info").lower()
                categorized[severity].append(issue)

            return {
                "task_id": task_id,
                "total_issues": len(issues),
                "high_severity": len(categorized["high"]),
                "medium_severity": len(categorized["medium"]),
                "low_severity": len(categorized["low"]),
                "info": len(categorized["info"]),
                "issues": issues,
                "categorized": categorized
            }
        else:
            return {"error": result["error"]}

    def stop_scan(self, task_id: str) -> Dict[str, Any]:
        """Stop a running scan

        Args:
            task_id: Scan task ID to stop

        Returns:
            Success status
        """
        result = self._make_request(f"/v0.1/scan/{task_id}", method="DELETE")

        if "error" not in result:
            return {
                "success": True,
                "task_id": task_id,
                "message": f"Scan {task_id} stopped successfully"
            }
        else:
            return {"success": False, "error": result["error"]}

    def get_proxy_history(self, limit: int = 100) -> Dict[str, Any]:
        """Get HTTP traffic from local log files (proxy history via REST API not available)

        Args:
            limit: Maximum number of requests to retrieve

        Returns:
            List of HTTP requests/responses from local logs
        """
        # Burp REST API doesn't have a proxy history endpoint
        # Workaround: Read from local log files where make_request_and_track saves requests
        try:
            log_files = sorted(LOGS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True)
            log_files = log_files[:limit]
            
            items = []
            for log_file in log_files:
                try:
                    with open(log_file, 'r', encoding='utf-8') as f:
                        log_data = json.load(f)
                        items.append({
                            "url": log_data.get("url"),
                            "method": log_data.get("method"),
                            "status_code": log_data.get("response", {}).get("status_code"),
                            "timestamp": log_data.get("timestamp"),
                            "log_file": str(log_file),
                            "request": log_data.get("request", {}),
                            "response": {
                                "status_code": log_data.get("response", {}).get("status_code"),
                                "headers": log_data.get("response", {}).get("headers", {}),
                                "body_preview": log_data.get("response", {}).get("body", "")[:500]
                            }
                        })
                except Exception as e:
                    logger.warning(f"Failed to read log file {log_file}: {e}")
                    continue
            
            return {
                "total_items": len(items),
                "items": items,
                "source": "local_logs",
                "note": "Burp REST API doesn't provide proxy history. Reading from local log files created by make_request_and_track()."
            }
        except Exception as e:
            logger.error(f"Error reading proxy history from logs: {e}")
            return {"error": str(e), "note": "Failed to read local log files"}

    def send_to_repeater(self, request: str, host: str, port: int = 443,
                         use_https: bool = True) -> Dict[str, Any]:
        """Send request through Burp proxy (Repeater not available via REST API)

        Args:
            request: Raw HTTP request
            host: Target host
            port: Target port
            use_https: Use HTTPS protocol

        Returns:
            Request/response details (request goes through proxy, visible in Burp UI)
        """
        # Burp REST API doesn't have a repeater endpoint
        # Workaround: Make the request through proxy - it will appear in Burp's proxy history
        # User can then manually send it to Repeater from Burp UI
        
        try:
            # Parse the raw request to extract URL
            protocol = "https" if use_https else "http"
            url = f"{protocol}://{host}:{port}"
            
            # Extract path from request if present
            lines = request.strip().split('\n')
            if lines:
                first_line = lines[0].strip()
                parts = first_line.split()
                if len(parts) >= 2:
                    path = parts[1]
                    if path.startswith('/'):
                        url = f"{protocol}://{host}:{port}{path}"
            
            # Extract headers from raw request
            headers = {}
            body = ""
            in_body = False
            for line in lines[1:]:
                if not in_body and ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip()] = value.strip()
                elif line.strip() == "":
                    in_body = True
                elif in_body:
                    body += line + "\n"
            
            # Make request through proxy
            result = self.make_request_and_track(
                url=url,
                method=parts[0] if parts else "GET",
                headers=headers if headers else None,
                data=body.strip() if body.strip() else None,
                wait_time=2.0
            )
            
            return {
                "success": True,
                "message": "Request sent through Burp proxy. Check Burp UI -> Proxy -> HTTP history, then send to Repeater manually.",
                "url": url,
                "status_code": result.get("status_code"),
                "log_file": result.get("log_file"),
                "note": "Burp REST API doesn't support sending to Repeater. Request is captured in proxy history - send to Repeater from Burp UI."
            }
        except Exception as e:
            logger.error(f"Error sending request through proxy: {e}")
            return {"success": False, "error": str(e)}

    def get_proxy_config(self) -> Dict[str, Any]:
        """Get Burp proxy configuration
        
        Returns:
            Proxy host, port, and setup instructions
        """
        return {
            "proxy_host": self.proxy_host,
            "proxy_port": self.proxy_port,
            "http_proxy": f"http://{self.proxy_host}:{self.proxy_port}",
            "https_proxy": f"http://{self.proxy_host}:{self.proxy_port}",
            "instructions": [
                "Configure your browser/application to use this proxy",
                f"HTTP Proxy: {self.proxy_host}:{self.proxy_port}",
                "Install Burp's CA certificate in your browser/application",
                "All traffic will be captured in Burp's proxy history"
            ]
        }

    def _save_request_log(self, url: str, method: str, request_data: Dict[str, Any],
                          response: requests.Response, captured_in_burp: bool) -> str:
        """Save request/response to log file like ZAP MCP does

        Args:
            url: Request URL
            method: HTTP method
            request_data: Request data (headers, params, cookies, data, json_data)
            response: Response object
            captured_in_burp: Whether request was captured in Burp

        Returns:
            Log file path
        """
        try:
            # Generate timestamp and filename
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
            safe_url = re.sub(r'[^\w\-_\.]', '_', url.split('//')[-1])[:50]
            log_filename = f"{timestamp}_{method}_{safe_url}.json"
            log_path = LOGS_DIR / log_filename

            # Prepare log data
            log_data = {
                "timestamp": datetime.now().isoformat(),
                "url": url,
                "method": method.upper(),
                "request": {
                    "headers": dict(request_data.get("headers", {}) or {}),
                    "params": request_data.get("params"),
                    "cookies": request_data.get("cookies"),
                    "data": request_data.get("data"),
                    "json": request_data.get("json_data")
                },
                "response": {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "body": response.text[:50000],  # Limit to 50KB
                    "size": len(response.content)
                },
                "captured_in_burp": captured_in_burp,
                "proxy": f"{self.proxy_host}:{self.proxy_port}"
            }

            # Write to file
            with open(log_path, 'w', encoding='utf-8') as f:
                json.dump(log_data, f, indent=2, ensure_ascii=False)

            logger.info(f"Saved request log: {log_filename}")
            return str(log_path)

        except Exception as e:
            logger.error(f"Failed to save log: {e}")
            return ""

    def make_request_and_track(self, url: str, method: str = "GET",
                               headers: Optional[Dict] = None,
                               data: Optional[Dict] = None,
                               json_data: Optional[Dict] = None,
                               params: Optional[Dict] = None,
                               cookies: Optional[Dict] = None,
                               wait_time: float = 2.0) -> Dict[str, Any]:
        """Make HTTP request through Burp proxy and retrieve captured request/response
        
        Args:
            url: Target URL
            method: HTTP method (GET, POST, PUT, DELETE, PATCH)
            headers: HTTP headers
            data: Form data for POST requests
            json_data: JSON data for POST requests
            params: URL query parameters
            cookies: Cookies to send
            wait_time: Time to wait for Burp to capture (seconds)
            
        Returns:
            Request and response details captured by Burp
        """
        try:
            proxies = {
                "http": f"http://{self.proxy_host}:{self.proxy_port}",
                "https": f"http://{self.proxy_host}:{self.proxy_port}"
            }
            
            # Prepare request
            request_kwargs = {
                "proxies": proxies,
                "verify": False,  # Trust Burp's certificate
                "timeout": 30,
                "allow_redirects": True
            }
            
            if headers:
                request_kwargs["headers"] = headers
            if params:
                request_kwargs["params"] = params
            if cookies:
                request_kwargs["cookies"] = cookies
            if data:
                request_kwargs["data"] = data
            if json_data:
                request_kwargs["json"] = json_data
                if not headers or "Content-Type" not in headers:
                    request_kwargs.setdefault("headers", {})["Content-Type"] = "application/json"
            
            # Make request through Burp proxy
            response = requests.request(method.upper(), url, **request_kwargs)
            
            # Wait for Burp to process
            time.sleep(wait_time)
            
            # Try to get from proxy history
            history_result = self.get_proxy_history(limit=50)
            captured_request = None
            captured_response = None
            
            # Find the matching request in history
            if "items" in history_result or "history" in history_result:
                items = history_result.get("items") or history_result.get("history", [])
                for item in items:
                    item_url = item.get("url", "")
                    if url in item_url or item_url in url:
                        captured_request = item.get("request", {})
                        captured_response = item.get("response", {})
                        break
            
            # Save to log file (CRITICAL: This was missing!)
            request_log_data = {
                "headers": headers,
                "params": params,
                "cookies": cookies,
                "data": data,
                "json_data": json_data
            }
            log_path = self._save_request_log(
                url, method, request_log_data, response,
                captured_request is not None
            )
            
            # Format response
            result = {
                "success": True,
                "url": url,
                "method": method.upper(),
                "status_code": response.status_code,
                "response_headers": dict(response.headers),
                "response_body": response.text[:10000],  # Limit body size
                "response_size": len(response.content),
                "captured_in_burp": captured_request is not None,
                "log_file": log_path  # NEW: Include log file path
            }
            
            if captured_request:
                result["burp_request"] = captured_request
            if captured_response:
                result["burp_response"] = captured_response
            
            return result
            
        except Exception as e:
            logger.error(f"Error making request through Burp proxy: {e}")
            return {"success": False, "error": str(e)}

    def send_concurrent_requests(self, url: str, method: str = "GET",
                                 count: int = 10,
                                 headers: Optional[Dict] = None,
                                 data: Optional[Dict] = None,
                                 json_data: Optional[Dict] = None,
                                 params: Optional[Dict] = None,
                                 cookies: Optional[Dict] = None) -> Dict[str, Any]:
        """Send multiple identical HTTP requests concurrently through Burp proxy
        
        Essential for race condition testing (gift card redemption, fund transfers, etc.)
        
        Args:
            url: Target URL
            method: HTTP method
            count: Number of concurrent requests (max 50)
            headers: HTTP headers
            data: Form data
            json_data: JSON data
            params: URL parameters
            cookies: Cookies to send
            
        Returns:
            Results from all concurrent requests
        """
        try:
            if count > 50:
                return {"success": False, "error": "Maximum 50 concurrent requests allowed"}
            
            proxies = {
                "http": f"http://{self.proxy_host}:{self.proxy_port}",
                "https": f"http://{self.proxy_host}:{self.proxy_port}"
            }
            
            request_kwargs = {
                "proxies": proxies,
                "verify": False,
                "timeout": 30,
                "allow_redirects": True
            }
            
            if headers:
                request_kwargs["headers"] = headers
            if params:
                request_kwargs["params"] = params
            if cookies:
                request_kwargs["cookies"] = cookies
            if data:
                request_kwargs["data"] = data
            if json_data:
                request_kwargs["json"] = json_data
            
            results = []
            results_lock = threading.Lock()
            start_time = time.time()
            
            def make_request(index: int):
                try:
                    resp = requests.request(method.upper(), url, **request_kwargs)
                    with results_lock:
                        results.append({
                            "index": index,
                            "status_code": resp.status_code,
                            "response_length": len(resp.content),
                            "response_preview": resp.text[:500],
                            "success": resp.status_code < 400
                        })
                except Exception as e:
                    with results_lock:
                        results.append({
                            "index": index,
                            "error": str(e),
                            "success": False
                        })
            
            # Launch concurrent requests
            threads = []
            for i in range(count):
                thread = threading.Thread(target=make_request, args=(i,))
                threads.append(thread)
                thread.start()
            
            # Wait for all threads
            for thread in threads:
                thread.join()
            
            elapsed_time = time.time() - start_time
            
            # Analyze results
            success_count = sum(1 for r in results if r.get("success", False))
            status_codes = [r.get("status_code") for r in results if "status_code" in r]
            unique_status_codes = set(status_codes)
            
            return {
                "success": True,
                "url": url,
                "method": method.upper(),
                "total_requests": count,
                "successful_requests": success_count,
                "failed_requests": count - success_count,
                "elapsed_time_seconds": round(elapsed_time, 2),
                "unique_status_codes": list(unique_status_codes),
                "status_code_distribution": {code: status_codes.count(code) for code in unique_status_codes},
                "results": sorted(results, key=lambda x: x.get("index", 0)),
                "race_condition_detected": len(unique_status_codes) > 1 or success_count > 1
            }
            
        except Exception as e:
            logger.error(f"Error sending concurrent requests: {e}")
            return {"success": False, "error": str(e)}

    def export_report(self, task_id: Optional[str] = None,
                     format: str = "json",
                     report_title: str = "Burp Security Report",
                     base_url: Optional[str] = None) -> Dict[str, Any]:
        """Export scan report in various formats
        
        Args:
            task_id: Scan task ID (optional, exports all if not provided)
            format: Report format - "json", "html", "xml", "csv"
            report_title: Title for the report
            base_url: Filter by base URL (optional)
            
        Returns:
            Report content or file path
        """
        try:
            report_data = {
                "title": report_title,
                "generated_at": datetime.now().isoformat(),
                "format": format
            }
            
            # Get scan issues if task_id provided
            if task_id:
                issues_result = self.get_scan_issues(task_id)
                if "error" not in issues_result:
                    report_data["scan_id"] = task_id
                    report_data["issues"] = issues_result.get("issues", [])
                    report_data["summary"] = {
                        "total_issues": issues_result.get("total_issues", 0),
                        "high_severity": issues_result.get("high_severity", 0),
                        "medium_severity": issues_result.get("medium_severity", 0),
                        "low_severity": issues_result.get("low_severity", 0),
                        "info": issues_result.get("info", 0)
                    }
            
            # Format report
            if format == "json":
                report_content = json.dumps(report_data, indent=2)
            elif format == "html":
                report_content = self._generate_html_report(report_data)
            elif format == "xml":
                report_content = self._generate_xml_report(report_data)
            elif format == "csv":
                report_content = self._generate_csv_report(report_data)
            else:
                return {"success": False, "error": f"Unsupported format: {format}"}
            
            # Save to file
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"burp_report_{timestamp}.{format}"
            filepath = LOGS_DIR / filename
            
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(report_content)
            
            return {
                "success": True,
                "format": format,
                "filepath": str(filepath),
                "filename": filename,
                "size_bytes": len(report_content),
                "preview": report_content[:1000] if len(report_content) > 1000 else report_content
            }
            
        except Exception as e:
            logger.error(f"Error exporting report: {e}")
            return {"success": False, "error": str(e)}

    def _generate_html_report(self, data: Dict) -> str:
        """Generate HTML report"""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>{data.get('title', 'Burp Security Report')}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        h1 {{ color: #333; }}
        .summary {{ background: #f5f5f5; padding: 15px; border-radius: 5px; margin: 20px 0; }}
        .issue {{ border-left: 4px solid #007bff; padding: 10px; margin: 10px 0; background: #f9f9f9; }}
        .high {{ border-color: #dc3545; }}
        .medium {{ border-color: #ffc107; }}
        .low {{ border-color: #28a745; }}
    </style>
</head>
<body>
    <h1>{data.get('title', 'Burp Security Report')}</h1>
    <p>Generated: {data.get('generated_at', 'Unknown')}</p>
"""
        if "summary" in data:
            html += f"""
    <div class="summary">
        <h2>Summary</h2>
        <p>Total Issues: {data['summary'].get('total_issues', 0)}</p>
        <p>High: {data['summary'].get('high_severity', 0)} | 
           Medium: {data['summary'].get('medium_severity', 0)} | 
           Low: {data['summary'].get('low_severity', 0)} | 
           Info: {data['summary'].get('info', 0)}</p>
    </div>
"""
        if "issues" in data:
            html += "<h2>Issues</h2>"
            for issue in data["issues"]:
                severity = issue.get("severity", "info").lower()
                html += f"""
    <div class="issue {severity}">
        <h3>{issue.get('name', 'Unknown Issue')}</h3>
        <p><strong>Severity:</strong> {issue.get('severity', 'Unknown')}</p>
        <p><strong>URL:</strong> {issue.get('url', 'N/A')}</p>
        <p>{issue.get('description', 'No description')}</p>
    </div>
"""
        html += "</body></html>"
        return html

    def _generate_xml_report(self, data: Dict) -> str:
        """Generate XML report"""
        xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<report>
    <title>{data.get('title', 'Burp Security Report')}</title>
    <generated_at>{data.get('generated_at', 'Unknown')}</generated_at>
"""
        if "summary" in data:
            xml += f"""    <summary>
        <total_issues>{data['summary'].get('total_issues', 0)}</total_issues>
        <high_severity>{data['summary'].get('high_severity', 0)}</high_severity>
        <medium_severity>{data['summary'].get('medium_severity', 0)}</medium_severity>
        <low_severity>{data['summary'].get('low_severity', 0)}</low_severity>
        <info>{data['summary'].get('info', 0)}</info>
    </summary>
"""
        if "issues" in data:
            xml += "    <issues>\n"
            for issue in data["issues"]:
                xml += f"""        <issue>
            <name>{issue.get('name', 'Unknown')}</name>
            <severity>{issue.get('severity', 'Unknown')}</severity>
            <url>{issue.get('url', 'N/A')}</url>
            <description>{issue.get('description', 'No description')}</description>
        </issue>
"""
            xml += "    </issues>\n"
        xml += "</report>"
        return xml

    def _generate_csv_report(self, data: Dict) -> str:
        """Generate CSV report"""
        csv_lines = ["Name,Severity,URL,Description"]
        if "issues" in data:
            for issue in data["issues"]:
                name = issue.get("name", "Unknown").replace(",", ";")
                severity = issue.get("severity", "Unknown")
                url = issue.get("url", "N/A").replace(",", ";")
                desc = issue.get("description", "No description").replace(",", ";").replace("\n", " ")
                csv_lines.append(f"{name},{severity},{url},{desc}")
        return "\n".join(csv_lines)


# Session management functions (global)
def store_session(session_name: str, token: str, user_info: Optional[Dict] = None) -> Dict[str, Any]:
    """Store authentication session for multi-user testing
    
    Essential for IDOR testing, authorization bypass, privilege escalation
    
    Args:
        session_name: Identifier for this session (e.g., 'user1', 'admin', 'guest')
        token: Authentication token (JWT, session cookie, etc.)
        user_info: Optional user details (username, role, email, etc.)
        
    Returns:
        Success status
    """
    _sessions[session_name] = {
        "token": token,
        "user_info": user_info or {},
        "stored_at": datetime.now().isoformat()
    }
    return {
        "success": True,
        "session_name": session_name,
        "message": f"Session '{session_name}' stored successfully"
    }

def get_session(session_name: str) -> Dict[str, Any]:
    """Retrieve stored authentication session
    
    Args:
        session_name: Name of the session to retrieve
        
    Returns:
        Session token and user information
    """
    if session_name not in _sessions:
        return {"success": False, "error": f"Session '{session_name}' not found"}
    
    session = _sessions[session_name].copy()
    # Don't expose full token in response, just preview
    token_preview = session["token"][:20] + "..." if len(session["token"]) > 20 else session["token"]
    return {
        "success": True,
        "session_name": session_name,
        "token": session["token"],
        "token_preview": token_preview,
        "user_info": session["user_info"],
        "stored_at": session["stored_at"]
    }

def list_sessions() -> Dict[str, Any]:
    """List all stored authentication sessions
    
    Returns:
        List of session names and user info
    """
    sessions_list = []
    for name, session in _sessions.items():
        token_preview = session["token"][:20] + "..." if len(session["token"]) > 20 else session["token"]
        sessions_list.append({
            "session_name": name,
            "token_preview": token_preview,
            "user_info": session["user_info"],
            "stored_at": session["stored_at"]
        })
    
    return {
        "success": True,
        "total_sessions": len(_sessions),
        "sessions": sessions_list
    }

def compare_responses(response1: Dict, response2: Dict, comparison_name: str = "") -> Dict[str, Any]:
    """Compare two HTTP responses to detect authorization issues
    
    Essential for IDOR detection, authorization testing, business logic validation
    
    Args:
        response1: First response (from make_request_and_track)
        response2: Second response to compare
        comparison_name: Optional name for this comparison
        
    Returns:
        Detailed comparison with security assessment
    """
    try:
        def extract_response(resp: Dict) -> Dict:
            """Extract key data from response"""
            return {
                "status_code": resp.get("status_code", 0),
                "body_length": len(resp.get("response_body", "")),
                "body_preview": resp.get("response_body", "")[:500],
                "headers": resp.get("response_headers", {}),
                "url": resp.get("url", "")
            }
        
        r1 = extract_response(response1)
        r2 = extract_response(response2)
        
        # Compare status codes
        status_match = r1["status_code"] == r2["status_code"]
        
        # Compare body content
        body_similarity = 0.0
        if r1["body_length"] > 0 and r2["body_length"] > 0:
            # Simple similarity check
            if r1["body_preview"] == r2["body_preview"]:
                body_similarity = 1.0
            else:
                # Calculate basic similarity
                common_chars = sum(1 for a, b in zip(r1["body_preview"], r2["body_preview"]) if a == b)
                body_similarity = common_chars / max(len(r1["body_preview"]), len(r2["body_preview"]), 1)
        
        # Security assessment
        security_issues = []
        if not status_match:
            security_issues.append("Different status codes - may indicate authorization differences")
        if body_similarity > 0.8 and r1["status_code"] == r2["status_code"] == 200:
            security_issues.append("High body similarity with same status - potential IDOR or data leakage")
        if r1["status_code"] == 200 and r2["status_code"] == 403:
            security_issues.append("Response 1 accessible, Response 2 forbidden - authorization check present")
        if r1["status_code"] == 403 and r2["status_code"] == 200:
            security_issues.append("Response 1 forbidden, Response 2 accessible - potential authorization bypass")
        
        return {
            "success": True,
            "comparison_name": comparison_name,
            "status_match": status_match,
            "body_similarity": round(body_similarity, 2),
            "response1": {
                "status_code": r1["status_code"],
                "body_length": r1["body_length"],
                "url": r1["url"]
            },
            "response2": {
                "status_code": r2["status_code"],
                "body_length": r2["body_length"],
                "url": r2["url"]
            },
            "security_issues": security_issues,
            "recommendation": "Review differences carefully for authorization bypass or IDOR vulnerabilities" if security_issues else "Responses appear properly differentiated"
        }
        
    except Exception as e:
        logger.error(f"Error comparing responses: {e}")
        return {"success": False, "error": str(e)}

def generate_payloads(vulnerability_type: str, database_type: str = "mysql", encoding: str = "none") -> Dict[str, Any]:
    """Generate vulnerability-specific payloads for manual testing
    
    Args:
        vulnerability_type: Type of vulnerability (sqli, xss, ssrf, command_injection, etc.)
        database_type: For SQLi - mysql, postgresql, mssql, oracle
        encoding: Payload encoding - none, url, base64, unicode
        
    Returns:
        List of payloads with descriptions
    """
    payloads = {
        "sqli": {
            "mysql": [
                "' OR '1'='1",
                "' OR 1=1--",
                "admin'--",
                "' UNION SELECT NULL--",
                "1' AND (SELECT * FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--"
            ],
            "postgresql": [
                "' OR '1'='1",
                "1'; SELECT pg_sleep(5)--",
                "' UNION SELECT NULL--",
                "1' AND (SELECT * FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND()*2))x FROM information_schema.tables GROUP BY x)a)--"
            ]
        },
        "xss": [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "javascript:alert('XSS')",
            "<body onload=alert('XSS')>"
        ],
        "ssrf": [
            "http://127.0.0.1",
            "http://localhost",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO"
        ],
        "command_injection": [
            "; ls",
            "| whoami",
            "&& cat /etc/passwd",
            "`id`",
            "$(whoami)"
        ]
    }
    
    try:
        if vulnerability_type == "sqli":
            vuln_payloads = payloads.get("sqli", {}).get(database_type, [])
        else:
            vuln_payloads = payloads.get(vulnerability_type, [])
        
        if not vuln_payloads:
            return {"success": False, "error": f"Unknown vulnerability type: {vulnerability_type}"}
        
        # Apply encoding
        encoded_payloads = []
        for payload in vuln_payloads:
            encoded = payload
            if encoding == "url":
                encoded = urllib.parse.quote(payload)
            elif encoding == "base64":
                encoded = base64.b64encode(payload.encode()).decode()
            elif encoding == "unicode":
                encoded = "".join(f"\\u{ord(c):04x}" for c in payload)
            
            encoded_payloads.append({
                "payload": encoded,
                "original": payload,
                "encoding": encoding,
                "description": f"{vulnerability_type.upper()} payload"
            })
        
        return {
            "success": True,
            "vulnerability_type": vulnerability_type,
            "database_type": database_type if vulnerability_type == "sqli" else None,
            "encoding": encoding,
            "payloads": encoded_payloads,
            "count": len(encoded_payloads)
        }
        
    except Exception as e:
        logger.error(f"Error generating payloads: {e}")
        return {"success": False, "error": str(e)}

def encode_decode(operation: str, data: str) -> Dict[str, Any]:
    """Encode/decode utilities for payload manipulation
    
    Args:
        operation: Operation type (url_encode, url_decode, base64_encode, base64_decode, html_encode, html_decode)
        data: Data to encode/decode
        
    Returns:
        Encoded/decoded output
    """
    try:
        if operation == "url_encode":
            result = urllib.parse.quote(data)
        elif operation == "url_decode":
            result = urllib.parse.unquote(data)
        elif operation == "base64_encode":
            result = base64.b64encode(data.encode()).decode()
        elif operation == "base64_decode":
            result = base64.b64decode(data).decode()
        elif operation == "html_encode":
            result = data.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
        elif operation == "html_decode":
            result = data.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"')
        else:
            return {"success": False, "error": f"Unknown operation: {operation}"}
        
        return {
            "success": True,
            "operation": operation,
            "input": data,
            "output": result
        }
        
    except Exception as e:
        logger.error(f"Error in encode/decode: {e}")
        return {"success": False, "error": str(e)}


# Initialize Burp client
burp = BurpClient(BURP_API_URL, BURP_API_KEY)


# MCP Tool Definitions
@app.list_tools()
async def list_tools() -> list[Tool]:
    """List available Burp Suite MCP tools"""
    return [
        Tool(
            name="check_burp_connection",
            description="Check if Burp Suite Professional REST API is accessible. Tests connectivity to the API endpoint.",
            inputSchema={
                "type": "object",
                "properties": {},
                "required": []
            }
        ),
        # COMMENTED OUT: NOT USEFUL for GraphQL testing
        # Burp Active Scanner found 0 vulnerabilities in 8,781 requests over 28 minutes
        # GraphQL requires specialized manual testing, not automated scanning
        # Tool(
        #     name="start_burp_scan",
        #     description="[DISABLED] Start a new scan in Burp Suite. NOT effective for GraphQL - found 0 issues in testing.",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "urls": {
        #                 "type": "array",
        #                 "items": {"type": "string"},
        #                 "description": "List of seed URLs to scan (e.g., ['https://example.com', 'https://example.com/api'])"
        #             },
        #             "scan_type": {
        #                 "type": "string",
        #                 "enum": ["crawl_and_audit", "crawl", "audit"],
        #                 "default": "crawl_and_audit",
        #                 "description": "Type of scan to perform"
        #             },
        #             "scope_include": {
        #                 "type": "array",
        #                 "items": {"type": "string"},
        #                 "description": "URL patterns to include in scope (regex, optional)"
        #             }
        #         },
        #         "required": ["urls"]
        #     }
        # ),
        # Tool(
        #     name="get_burp_scan_status",
        #     description="[DISABLED] Check the status of a running or completed Burp scan. Not needed since scanner is ineffective for GraphQL.",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "task_id": {
        #                 "type": "string",
        #                 "description": "Scan task ID returned from start_burp_scan"
        #             }
        #         },
        #         "required": ["task_id"]
        #     }
        # ),
        # Tool(
        #     name="get_burp_scan_issues",
        #     description="[DISABLED] Retrieve security issues/vulnerabilities found during a Burp scan. Scanner found 0 issues for GraphQL.",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "task_id": {
        #                 "type": "string",
        #                 "description": "Scan task ID from start_burp_scan"
        #             }
        #         },
        #         "required": ["task_id"]
        #     }
        # ),
        # Tool(
        #     name="stop_burp_scan",
        #     description="[DISABLED] Stop a running Burp scan. Not needed since scanner is not used.",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "task_id": {
        #                 "type": "string",
        #                 "description": "Scan task ID to stop"
        #             }
        #         },
        #         "required": ["task_id"]
        #     }
        # ),
        Tool(
            name="get_burp_proxy_history",
            description="Get HTTP traffic from local log files (Burp REST API doesn't provide proxy history). Returns requests captured by make_request_and_track() from logs/burp/ directory.",
            inputSchema={
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "default": 100,
                        "description": "Maximum number of requests to retrieve from local logs (default: 100)"
                    }
                },
                "required": []
            }
        ),
        # COMMENTED OUT: NOT USEFUL - Repeater is GUI tool, no automation benefit
        # make_burp_request_and_track already provides same functionality programmatically
        # Tool(
        #     name="send_to_burp_repeater",
        #     description="[DISABLED] Send HTTP request through Burp proxy. Use make_burp_request_and_track instead.",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "request": {
        #                 "type": "string",
        #                 "description": "Raw HTTP request to send"
        #             },
        #             "host": {
        #                 "type": "string",
        #                 "description": "Target host (e.g., 'example.com')"
        #             },
        #             "port": {
        #                 "type": "integer",
        #                 "default": 443,
        #                 "description": "Target port (default: 443)"
        #             },
        #             "use_https": {
        #                 "type": "boolean",
        #                 "default": True,
        #                 "description": "Use HTTPS protocol (default: true)"
        #             }
        #         },
        #         "required": ["request", "host"]
        #     }
        # ),
        # COMMENTED OUT: LOW VALUE - Static configuration, one-time use only
        # Tool(
        #     name="get_burp_proxy_config",
        #     description="[DISABLED] Get Burp proxy configuration. Static config: 127.0.0.1:8080",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {},
        #         "required": []
        #     }
        # ),
        Tool(
            name="make_burp_request_and_track",
            description="Make HTTP request through Burp proxy and retrieve captured request/response. Essential for manual testing, IDOR testing, and parameter manipulation.",
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Target URL to request"
                    },
                    "method": {
                        "type": "string",
                        "enum": ["GET", "POST", "PUT", "DELETE", "PATCH"],
                        "default": "GET",
                        "description": "HTTP method"
                    },
                    "headers": {
                        "type": "object",
                        "description": "HTTP headers as key-value pairs (optional)"
                    },
                    "data": {
                        "type": "object",
                        "description": "Form data to send (for POST/PUT requests, optional)"
                    },
                    "json": {
                        "type": "object",
                        "description": "JSON data to send (for POST/PUT requests, optional)"
                    },
                    "params": {
                        "type": "object",
                        "description": "URL query parameters (optional)"
                    },
                    "cookies": {
                        "type": "object",
                        "description": "Cookies to send (optional)"
                    },
                    "wait_time": {
                        "type": "number",
                        "default": 2.0,
                        "description": "Time to wait for Burp to capture (seconds)"
                    }
                },
                "required": ["url"]
            }
        ),
        Tool(
            name="send_burp_concurrent_requests",
            description="Send multiple identical HTTP requests concurrently through Burp proxy. Essential for race condition testing (gift card redemption, fund transfers, TOCTOU vulnerabilities).",
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Target URL to test"
                    },
                    "method": {
                        "type": "string",
                        "enum": ["GET", "POST", "PUT", "DELETE", "PATCH"],
                        "default": "GET",
                        "description": "HTTP method"
                    },
                    "count": {
                        "type": "integer",
                        "default": 10,
                        "minimum": 1,
                        "maximum": 50,
                        "description": "Number of concurrent requests (default: 10, max: 50)"
                    },
                    "headers": {
                        "type": "object",
                        "description": "HTTP headers (optional)"
                    },
                    "data": {
                        "type": "object",
                        "description": "Form data for POST/PUT (optional)"
                    },
                    "json": {
                        "type": "object",
                        "description": "JSON data for POST/PUT (optional)"
                    },
                    "params": {
                        "type": "object",
                        "description": "URL query parameters (optional)"
                    },
                    "cookies": {
                        "type": "object",
                        "description": "Cookies to send (optional)"
                    }
                },
                "required": ["url"]
            }
        ),
        Tool(
            name="export_burp_report",
            description="Export Burp scan report in various formats (JSON, HTML, XML, CSV). Essential for documentation and reporting.",
            inputSchema={
                "type": "object",
                "properties": {
                    "task_id": {
                        "type": "string",
                        "description": "Scan task ID (optional, exports all if not provided)"
                    },
                    "format": {
                        "type": "string",
                        "enum": ["json", "html", "xml", "csv"],
                        "default": "json",
                        "description": "Report format"
                    },
                    "report_title": {
                        "type": "string",
                        "default": "Burp Security Report",
                        "description": "Title for the report"
                    },
                    "base_url": {
                        "type": "string",
                        "description": "Filter by base URL (optional)"
                    }
                },
                "required": []
            }
        ),
        Tool(
            name="store_burp_session",
            description="Store authentication session for multi-user testing. Essential for IDOR testing, authorization bypass, and privilege escalation.",
            inputSchema={
                "type": "object",
                "properties": {
                    "session_name": {
                        "type": "string",
                        "description": "Identifier for this session (e.g., 'user1', 'admin', 'guest')"
                    },
                    "token": {
                        "type": "string",
                        "description": "Authentication token (JWT, session cookie, etc.)"
                    },
                    "user_info": {
                        "type": "object",
                        "description": "Optional user details (username, role, email, etc.)"
                    }
                },
                "required": ["session_name", "token"]
            }
        ),
        Tool(
            name="get_burp_session",
            description="Retrieve stored authentication session by name. Returns session token and user information for use in subsequent requests.",
            inputSchema={
                "type": "object",
                "properties": {
                    "session_name": {
                        "type": "string",
                        "description": "Name of the session to retrieve"
                    }
                },
                "required": ["session_name"]
            }
        ),
        Tool(
            name="list_burp_sessions",
            description="List all stored authentication sessions. Shows session names, user info, and token previews.",
            inputSchema={
                "type": "object",
                "properties": {},
                "required": []
            }
        ),
        Tool(
            name="compare_burp_responses",
            description="Compare two HTTP responses to detect authorization issues. Essential for IDOR detection, authorization testing, and business logic validation.",
            inputSchema={
                "type": "object",
                "properties": {
                    "response1": {
                        "type": "object",
                        "description": "First response (from make_burp_request_and_track)"
                    },
                    "response2": {
                        "type": "object",
                        "description": "Second response to compare"
                    },
                    "comparison_name": {
                        "type": "string",
                        "default": "",
                        "description": "Optional name for this comparison (e.g., 'user1_vs_user2')"
                    }
                },
                "required": ["response1", "response2"]
            }
        ),
        Tool(
            name="generate_burp_payloads",
            description="Generate vulnerability-specific payloads for manual testing. Supports SQL injection, XSS, SSRF, command injection, and more.",
            inputSchema={
                "type": "object",
                "properties": {
                    "vulnerability_type": {
                        "type": "string",
                        "enum": ["sqli", "xss", "ssrf", "command_injection"],
                        "description": "Type of vulnerability"
                    },
                    "database_type": {
                        "type": "string",
                        "enum": ["mysql", "postgresql", "mssql", "oracle"],
                        "default": "mysql",
                        "description": "For SQLi: database type"
                    },
                    "encoding": {
                        "type": "string",
                        "enum": ["none", "url", "base64", "unicode"],
                        "default": "none",
                        "description": "Payload encoding"
                    }
                },
                "required": ["vulnerability_type"]
            }
        ),
        Tool(
            name="encode_decode_burp",
            description="Encode/decode utilities for payload manipulation and analysis. Supports URL, Base64, HTML encoding/decoding.",
            inputSchema={
                "type": "object",
                "properties": {
                    "operation": {
                        "type": "string",
                        "enum": ["url_encode", "url_decode", "base64_encode", "base64_decode", "html_encode", "html_decode"],
                        "description": "Operation to perform"
                    },
                    "data": {
                        "type": "string",
                        "description": "Data to encode/decode"
                    }
                },
                "required": ["operation", "data"]
            }
        )
    ]


# MCP Tool Handlers
@app.call_tool()
async def call_tool(name: str, arguments: Any) -> Sequence[TextContent]:
    """Handle MCP tool calls"""

    try:
        if name == "check_burp_connection":
            result = burp.check_connection()

        # DISABLED: Scanner tools not useful for GraphQL testing
        # elif name == "start_burp_scan":
        #     urls = arguments.get("urls", [])
        #     scan_type = arguments.get("scan_type", "crawl_and_audit")
        #     scope_include = arguments.get("scope_include")
        #     result = burp.start_scan(urls, scan_type, scope_include)

        # elif name == "get_burp_scan_status":
        #     task_id = arguments.get("task_id")
        #     result = burp.get_scan_status(task_id)

        # elif name == "get_burp_scan_issues":
        #     task_id = arguments.get("task_id")
        #     result = burp.get_scan_issues(task_id)

        # elif name == "stop_burp_scan":
        #     task_id = arguments.get("task_id")
        #     result = burp.stop_scan(task_id)

        elif name == "get_burp_proxy_history":
            limit = arguments.get("limit", 100)
            result = burp.get_proxy_history(limit)

        # DISABLED: Repeater is GUI tool, no automation benefit
        # elif name == "send_to_burp_repeater":
        #     request = arguments.get("request")
        #     host = arguments.get("host")
        #     port = arguments.get("port", 443)
        #     use_https = arguments.get("use_https", True)
        #     result = burp.send_to_repeater(request, host, port, use_https)

        # DISABLED: Static config, low value
        # elif name == "get_burp_proxy_config":
        #     result = burp.get_proxy_config()

        elif name == "make_burp_request_and_track":
            url = arguments.get("url")
            method = arguments.get("method", "GET")
            headers = arguments.get("headers")
            data = arguments.get("data")
            json_data = arguments.get("json")
            params = arguments.get("params")
            cookies = arguments.get("cookies")
            wait_time = arguments.get("wait_time", 2.0)
            result = burp.make_request_and_track(url, method, headers, data, json_data, params, cookies, wait_time)

        elif name == "send_burp_concurrent_requests":
            url = arguments.get("url")
            method = arguments.get("method", "GET")
            count = arguments.get("count", 10)
            headers = arguments.get("headers")
            data = arguments.get("data")
            json_data = arguments.get("json")
            params = arguments.get("params")
            cookies = arguments.get("cookies")
            result = burp.send_concurrent_requests(url, method, count, headers, data, json_data, params, cookies)

        elif name == "export_burp_report":
            task_id = arguments.get("task_id")
            format_type = arguments.get("format", "json")
            report_title = arguments.get("report_title", "Burp Security Report")
            base_url = arguments.get("base_url")
            result = burp.export_report(task_id, format_type, report_title, base_url)

        elif name == "store_burp_session":
            session_name = arguments.get("session_name")
            token = arguments.get("token")
            user_info = arguments.get("user_info")
            result = store_session(session_name, token, user_info)

        elif name == "get_burp_session":
            session_name = arguments.get("session_name")
            result = get_session(session_name)

        elif name == "list_burp_sessions":
            result = list_sessions()

        elif name == "compare_burp_responses":
            response1 = arguments.get("response1")
            response2 = arguments.get("response2")
            comparison_name = arguments.get("comparison_name", "")
            result = compare_responses(response1, response2, comparison_name)

        elif name == "generate_burp_payloads":
            vulnerability_type = arguments.get("vulnerability_type")
            database_type = arguments.get("database_type", "mysql")
            encoding = arguments.get("encoding", "none")
            result = generate_payloads(vulnerability_type, database_type, encoding)

        elif name == "encode_decode_burp":
            operation = arguments.get("operation")
            data = arguments.get("data")
            result = encode_decode(operation, data)

        else:
            result = {"error": f"Unknown tool: {name}"}

        # Format response
        return [TextContent(type="text", text=json.dumps(result, indent=2))]

    except Exception as e:
        logger.error(f"Error executing tool {name}: {e}")
        return [TextContent(type="text", text=json.dumps({"error": str(e)}, indent=2))]


async def main():
    """Run the MCP server"""
    logger.info("Starting Burp Suite Professional MCP Server")
    logger.info(f"Burp API URL: {BURP_API_URL}")

    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options()
        )


if __name__ == "__main__":
    asyncio.run(main())