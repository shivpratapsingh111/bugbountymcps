#!/usr/bin/env python3
"""
MCP Server for OWASP ZAP Integration
Exposes OWASP ZAP functionality as MCP tools for Cursor
"""
import asyncio
import json
import logging
import os
import requests
import time
import urllib3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from dotenv import load_dotenv

# Disable SSL warnings for ZAP proxy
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

# OWASP ZAP Configuration
ZAP_API_URL = os.getenv("ZAP_API_URL", "http://127.0.0.1:8081")
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "")

# Logs directory - use absolute path to ensure it works from any location
LOGS_DIR = Path(__file__).parent.absolute() / "logs" / "zap"
LOGS_DIR.mkdir(parents=True, exist_ok=True)
# Ensure directory exists and is writable
if not LOGS_DIR.exists():
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        logger.warning(f"Could not create logs directory: {e}")
        # Fallback to temp directory
        import tempfile
        LOGS_DIR = Path(tempfile.gettempdir()) / "zap_logs"
        LOGS_DIR.mkdir(parents=True, exist_ok=True)

# Create MCP server instance
app = Server("owasp-zap-security")


class ZAPClient:
    """Client for interacting with OWASP ZAP REST API"""
    
    def __init__(self, api_url: str, api_key: str = ""):
        self.api_url = api_url.rstrip('/')
        self.api_key = api_key
        self.base_url = f"{self.api_url}/JSON"
        self.params = {}
        if api_key:
            self.params["apikey"] = api_key

    def _get_proxy_port(self) -> str:
        """Extract proxy port from API URL

        Returns:
            Proxy port as string (default: "8081")
        """
        try:
            from urllib.parse import urlparse
            api_parsed = urlparse(self.api_url)
            if api_parsed.port:
                return str(api_parsed.port)
            return "8081" if "8081" in self.api_url else "8080"
        except Exception:
            return "8081"

    def _ensure_site_in_context(self, base_url: str, proxy_port: str) -> bool:
        """Ensure a site is in ZAP's context by accessing it through proxy

        Args:
            base_url: Base URL to check/add (e.g., https://example.com)
            proxy_port: Proxy port to use

        Returns:
            True if site is in context or was successfully added
        """
        try:
            # Check if site is in ZAP's sites tree
            sites_result = self._make_request("/core/view/sites/")
            site_in_context = False

            if sites_result["success"]:
                sites = sites_result["data"]
                if isinstance(sites, list):
                    site_in_context = any(base_url in str(site) for site in sites)
                elif isinstance(sites, dict) and "sites" in sites:
                    sites_list = sites["sites"]
                    if isinstance(sites_list, list):
                        site_in_context = any(base_url in str(site) for site in sites_list)

            if not site_in_context:
                logger.info(f"Site {base_url} not in ZAP context, accessing it first...")
                try:
                    proxies = {
                        "http": f"http://127.0.0.1:{proxy_port}",
                        "https": f"http://127.0.0.1:{proxy_port}"
                    }
                    response = requests.get(base_url, proxies=proxies, verify=False, timeout=10)
                    logger.info(f"Successfully accessed {base_url} through ZAP proxy (status: {response.status_code})")
                    time.sleep(1)
                    return True
                except Exception as e:
                    logger.warning(f"Could not pre-access site: {e}, continuing anyway...")
                    return False

            return True
        except Exception as e:
            logger.warning(f"Error checking/adding site to context: {e}, continuing anyway...")
            return False

    def _make_request(self, endpoint: str, method: str = "GET", params: Optional[Dict] = None) -> Dict:
        """Make a request to ZAP API"""
        try:
            request_params = self.params.copy()
            if params:
                request_params.update(params)
            
            url = f"{self.base_url}{endpoint}"
            
            if method == "GET":
                response = requests.get(url, params=request_params, timeout=30)
            elif method == "POST":
                response = requests.post(url, params=request_params, timeout=30)
            else:
                return {"success": False, "error": f"Unsupported method: {method}"}
            
            # Check for errors before parsing JSON
            if response.status_code != 200:
                try:
                    error_data = response.json()
                    error_msg = error_data.get("message", error_data.get("error", response.text))
                    return {"success": False, "error": f"HTTP {response.status_code}: {error_msg}", "status_code": response.status_code, "response": error_data}
                except:
                    return {"success": False, "error": f"HTTP {response.status_code}: {response.text}", "status_code": response.status_code}
            
            result = response.json()
            
            # ZAP API returns results in various formats:
            # - {"Result": "value"} - for some endpoints
            # - {"code": "ok", "message": "..."} - for some endpoints
            # - {"scan": "0"} - for spider/active scan endpoints (scan ID)
            # - Direct value - for some endpoints
            
            if "Result" in result:
                return {"success": True, "data": result["Result"]}
            elif "scan" in result:
                # Spider/active scan returns {"scan": "scan_id"}
                return {"success": True, "data": result["scan"]}
            elif "code" in result:
                if result["code"] == "ok":
                    return {"success": True, "data": result}
                else:
                    return {"success": False, "error": result.get("message", f"ZAP API error: {result.get('code')}"), "response": result}
            else:
                return {"success": True, "data": result}
        except requests.exceptions.RequestException as e:
            return {"success": False, "error": str(e)}
        except json.JSONDecodeError as e:
            return {"success": False, "error": f"Invalid JSON response: {str(e)}"}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def check_connection(self) -> Dict:
        """Check if ZAP is running and accessible"""
        return self._make_request("/core/view/version/")
    
    def spider_scan(self, url: str, max_children: int = 10, recurse: bool = True, scan_path: bool = False) -> Dict:
        """Start a spider scan on a target URL

        Args:
            url: Target URL to scan
            max_children: Maximum number of children to crawl per node
            recurse: Whether to recursively crawl discovered links
            scan_path: If True, scan the specific path. If False (default), scan entire domain.

        Note: The URL must be in ZAP's sites tree first. Access it via make_request_and_track
        or browse to it through ZAP proxy before running spider scan.
        """
        # DISABLED: Use manual browsing or make_request_and_track instead
        return {"success": False, "error": "spider_scan is disabled. Use make_request_and_track() or manual browsing instead."}
        
        from urllib.parse import urlparse
        parsed_url = urlparse(url)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}".rstrip('/')

        proxy_port = self._get_proxy_port()
        self._ensure_site_in_context(base_url, proxy_port)

        scan_url = url if scan_path else base_url

        params = {
            "url": scan_url,
            "maxChildren": str(max_children),
            "recurse": "true" if recurse else "false"
        }
        logger.info(f"Starting spider scan on {scan_url}")
        result = self._make_request("/spider/action/scan/", method="GET", params=params)

        if not result["success"]:
            logger.info("GET failed, trying POST method...")
            result = self._make_request("/spider/action/scan/", method="POST", params=params)

        if not result["success"]:
            error_msg = result.get("error", "Unknown error")
            logger.error(f"Spider scan failed: {error_msg}")
            return {
                "success": False,
                "error": f"Failed to start spider scan: {error_msg}",
                "url_attempted": scan_url,
                "suggestions": [
                    "Ensure the site is accessible through ZAP proxy",
                    "Check that ZAP has the site in its context (Sites tree)",
                    "Try accessing the URL manually through ZAP proxy first using make_request_and_track",
                    "Verify ZAP API is properly configured and API key is correct"
                ]
            }

        return result
    
    def get_spider_status(self, scan_id: str) -> Dict:
        """Get status of a spider scan"""
        return self._make_request(f"/spider/view/status/?scanId={scan_id}")

    def stop_spider_scan(self, scan_id: str) -> Dict:
        """Stop a running spider scan"""
        params = {"scanId": scan_id}
        result = self._make_request("/spider/action/stop/", method="GET", params=params)
        if result["success"]:
            return {"success": True, "message": f"Spider scan {scan_id} stopped", "scan_id": scan_id}
        return result

    def remove_spider_scan(self, scan_id: str) -> Dict:
        """Remove a completed or stopped spider scan from memory"""
        params = {"scanId": scan_id}
        result = self._make_request("/spider/action/removeScan/", method="GET", params=params)
        if result["success"]:
            return {"success": True, "message": f"Spider scan {scan_id} removed", "scan_id": scan_id}
        return result

    def ajax_spider_scan(self, url: str, max_crawl_depth: int = 5, max_duration: int = 60) -> Dict:
        """Start an AJAX Spider scan on a target URL
        
        AJAX Spider uses a headless browser to crawl JavaScript-heavy applications.
        This is essential for modern SPAs (Single Page Applications) built with React, Vue, Angular, etc.
        
        Args:
            url: Target URL to scan
            max_crawl_depth: Maximum depth to crawl (default: 5)
            max_duration: Maximum duration in minutes (default: 60)
        """
        # DISABLED: Use make_request_and_track with wait_for_render=True instead
        return {"success": False, "error": "ajax_spider_scan is disabled. Use make_request_and_track(url, wait_for_render=True) instead."}
        
        from urllib.parse import urlparse
        parsed_url = urlparse(url)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}".rstrip('/')
        
        # First, ensure the URL is in ZAP's context
        try:
            sites_result = self._make_request("/core/view/sites/")
            site_in_context = False
            if sites_result["success"]:
                sites = sites_result["data"]
                if isinstance(sites, list):
                    site_in_context = any(base_url in str(site) for site in sites)
                elif isinstance(sites, dict) and "sites" in sites:
                    sites_list = sites["sites"]
                    if isinstance(sites_list, list):
                        site_in_context = any(base_url in str(site) for site in sites_list)
            
            if not site_in_context:
                logger.info(f"Site {base_url} not in ZAP context, accessing it first...")
                try:
                    import requests
                    proxy_port = self._get_proxy_port()
                    proxies = {
                        "http": f"http://127.0.0.1:{proxy_port}",
                        "https": f"http://127.0.0.1:{proxy_port}"
                    }
                    response = requests.get(base_url, proxies=proxies, verify=False, timeout=10)
                    logger.info(f"Successfully accessed {base_url} through ZAP proxy (status: {response.status_code})")
                    time.sleep(1)
                except Exception as e:
                    logger.warning(f"Could not pre-access site: {e}, continuing anyway...")
        except Exception as e:
            logger.warning(f"Error checking/adding site to context: {e}, continuing with scan...")
        
        # Set AJAX Spider options
        try:
            # Set max crawl depth
            self._make_request("/ajaxSpider/action/setOptionMaxCrawlDepth/", params={"Integer": str(max_crawl_depth)})
            # Set max duration
            self._make_request("/ajaxSpider/action/setOptionMaxDuration/", params={"Integer": str(max_duration)})
        except Exception as e:
            logger.warning(f"Could not set AJAX Spider options: {e}, using defaults...")
        
        # Start AJAX Spider scan
        params = {"url": url}
        logger.info(f"Starting AJAX Spider scan on {url}...")
        result = self._make_request("/ajaxSpider/action/scan/", method="GET", params=params)
        
        if not result["success"]:
            # Try POST method
            result = self._make_request("/ajaxSpider/action/scan/", method="POST", params=params)
        
        return result
    
    def get_ajax_spider_status(self) -> Dict:
        """Get status of AJAX Spider scan
        
        Returns:
            Dict with status information including:
            - status: "running" or "stopped"
            - results: Number of URLs found
        """
        status_result = self._make_request("/ajaxSpider/view/status/")
        results_result = self._make_request("/ajaxSpider/view/results/")
        
        result = {
            "success": status_result["success"],
            "status": status_result.get("data", "unknown") if status_result["success"] else "error",
            "results_count": 0
        }
        
        if results_result["success"]:
            results = results_result.get("data", [])
            if isinstance(results, list):
                result["results_count"] = len(results)
            elif isinstance(results, dict) and "results" in results:
                result["results_count"] = len(results["results"]) if isinstance(results["results"], list) else 0
        
        return result

    def stop_ajax_spider_scan(self) -> Dict:
        """Stop the running AJAX Spider scan"""
        result = self._make_request("/ajaxSpider/action/stop/", method="GET")
        if result["success"]:
            return {"success": True, "message": "AJAX Spider scan stopped"}
        return result

    def active_scan(self, url: str, recurse: bool = True, scan_path: bool = False) -> Dict:
        """Start an active scan on a target URL

        Args:
            url: Target URL to scan
            recurse: Whether to recursively scan discovered URLs
            scan_path: If True, scan the specific path. If False (default), scan entire domain.

        Note: The URL must be in ZAP's sites tree first. Access it via make_request_and_track
        or browse to it through ZAP proxy before running active scan.
        """
        from urllib.parse import urlparse
        parsed_url = urlparse(url)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}".rstrip('/')

        proxy_port = self._get_proxy_port()
        self._ensure_site_in_context(base_url, proxy_port)

        scan_url = url if scan_path else base_url

        params = {
            "url": scan_url,
            "recurse": "true" if recurse else "false"
        }
        logger.info(f"Starting active scan on {scan_url}")
        result = self._make_request("/ascan/action/scan/", method="GET", params=params)

        if not result["success"]:
            logger.info("GET failed, trying POST method...")
            result = self._make_request("/ascan/action/scan/", method="POST", params=params)

        if not result["success"]:
            error_msg = result.get("error", "Unknown error")
            logger.error(f"Active scan failed: {error_msg}")
            return {
                "success": False,
                "error": f"Failed to start active scan: {error_msg}",
                "url_attempted": scan_url,
                "suggestions": [
                    "Ensure the site is accessible through ZAP proxy",
                    "Check that ZAP has the site in its context (Sites tree)",
                    "Try accessing the URL manually through ZAP proxy first using make_request_and_track",
                    "Verify ZAP API is properly configured and API key is correct",
                    "Note: Active scans can be resource-intensive and may take time to start"
                ]
            }

        return result
    
    def get_active_scan_status(self, scan_id: str) -> Dict:
        """Get status of an active scan"""
        return self._make_request(f"/ascan/view/status/?scanId={scan_id}")

    def stop_active_scan(self, scan_id: str) -> Dict:
        """Stop a running active scan"""
        params = {"scanId": scan_id}
        result = self._make_request("/ascan/action/stop/", method="GET", params=params)
        if result["success"]:
            return {"success": True, "message": f"Active scan {scan_id} stopped", "scan_id": scan_id}
        return result

    def remove_active_scan(self, scan_id: str) -> Dict:
        """Remove a completed or stopped active scan from memory"""
        params = {"scanId": scan_id}
        result = self._make_request("/ascan/action/removeScan/", method="GET", params=params)
        if result["success"]:
            return {"success": True, "message": f"Active scan {scan_id} removed", "scan_id": scan_id}
        return result

    def get_alerts(self, base_url: Optional[str] = None, risk: Optional[str] = None,
                   start: int = 0, count: int = 100) -> Dict:
        """Get alerts/vulnerabilities detected by ZAP

        Args:
            base_url: Filter alerts by base URL (optional)
            risk: Filter by risk level (optional)
            start: Starting index for pagination (default: 0)
            count: Maximum number of alerts to return (default: 100, max: 1000)
        """
        params = {}
        if base_url:
            params["baseurl"] = base_url
        if risk:
            params["riskId"] = self._risk_to_id(risk)
        params["start"] = str(start)
        params["count"] = str(min(count, 1000))

        result = self._make_request("/core/view/alerts/", params=params)
        if result["success"]:
            alerts = result["data"]
            if isinstance(alerts, list):
                return {
                    "success": True,
                    "data": alerts,
                    "count": len(alerts),
                    "start": start,
                    "has_more": len(alerts) == count,
                    "pagination_note": f"Showing {len(alerts)} alerts starting at index {start}"
                }
            return result
        return result
    
    def _risk_to_id(self, risk: str) -> str:
        """Convert risk level string to ZAP risk ID"""
        risk_map = {
            "high": "3",
            "medium": "2",
            "low": "1",
            "informational": "0",
            "info": "0"
        }
        return risk_map.get(risk.lower(), "0")
    
    def get_urls(self, base_url: Optional[str] = None, start: int = 0, count: int = 100) -> Dict:
        """Get URLs discovered by ZAP

        Args:
            base_url: Filter URLs by base URL (optional)
            start: Starting index for pagination (default: 0)
            count: Maximum number of URLs to return (default: 100, max: 1000)
        """
        params = {}
        if base_url:
            params["baseurl"] = base_url
        params["start"] = str(start)
        params["count"] = str(min(count, 1000))

        result = self._make_request("/core/view/urls/", params=params)
        if result["success"]:
            urls = result["data"]
            if isinstance(urls, list):
                return {
                    "success": True,
                    "data": urls,
                    "count": len(urls),
                    "start": start,
                    "has_more": len(urls) == count,
                    "pagination_note": f"Showing {len(urls)} URLs starting at index {start}"
                }
            return result
        return result
    
    def send_request(self, request: str) -> Dict:
        """Send a raw HTTP request through ZAP

        Args:
            request: Raw HTTP request string (must include method, path, and headers)
        """
        if not request or not request.strip():
            return {"success": False, "error": "Request string cannot be empty"}

        first_line = request.split('\n')[0].strip()
        valid_methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']
        if not any(first_line.startswith(method) for method in valid_methods):
            return {
                "success": False,
                "error": "Invalid request format. First line must start with HTTP method",
                "example": "GET /path HTTP/1.1\nHost: example.com\n\n"
            }

        params = {"request": request}
        return self._make_request("/core/action/sendRequest/", method="POST", params=params)

    def export_report(self, format: str = "html", report_title: str = "ZAP Security Report",
                      report_description: str = "", base_url: Optional[str] = None) -> Dict:
        """Export a security report in various formats

        Args:
            format: Report format (html, xml, json, md)
            report_title: Title for the report
            report_description: Description for the report
            base_url: Filter report to specific base URL (optional)
        """
        valid_formats = ["html", "xml", "json", "md"]
        if format.lower() not in valid_formats:
            return {"success": False, "error": f"Invalid format. Must be: {', '.join(valid_formats)}"}

        format_lower = format.lower()
        params = {"title": report_title, "description": report_description}
        if base_url:
            params["sites"] = base_url

        endpoint_map = {
            "html": "/core/other/htmlreport/",
            "xml": "/core/other/xmlreport/",
            "json": "/core/other/jsonreport/",
            "md": "/core/other/mdreport/"
        }

        result = self._make_request(endpoint_map[format_lower], params=params)

        if result["success"]:
            report_content = result["data"]
            try:
                from datetime import datetime
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = f"zap_report_{timestamp}.{format_lower}"
                report_file = LOGS_DIR / filename

                with open(report_file, 'w', encoding='utf-8') as f:
                    if isinstance(report_content, dict):
                        json.dump(report_content, f, indent=2)
                    else:
                        f.write(str(report_content))

                return {
                    "success": True,
                    "format": format_lower,
                    "report_file": str(report_file),
                    "message": f"Report saved to {report_file}"
                }
            except Exception as e:
                return {
                    "success": True,
                    "report_content": report_content,
                    "warning": f"Could not save to file: {e}"
                }

        return result

    def configure_context(self, context_name: str, include_regexes: Optional[list] = None,
                         exclude_regexes: Optional[list] = None) -> Dict:
        """Configure a ZAP context with include/exclude URL patterns

        Args:
            context_name: Name for the context
            include_regexes: List of regex patterns to include in context
            exclude_regexes: List of regex patterns to exclude from context
        """
        params = {"contextName": context_name}
        result = self._make_request("/context/action/newContext/", method="GET", params=params)

        if not result["success"]:
            return result

        context_id = result["data"]

        if include_regexes:
            for regex in include_regexes:
                self._make_request("/context/action/includeInContext/",
                                 method="GET",
                                 params={"contextName": context_name, "regex": regex})

        if exclude_regexes:
            for regex in exclude_regexes:
                self._make_request("/context/action/excludeFromContext/",
                                 method="GET",
                                 params={"contextName": context_name, "regex": regex})

        return {
            "success": True,
            "context_name": context_name,
            "context_id": context_id,
            "message": f"Context '{context_name}' configured"
        }

    def get_contexts(self) -> Dict:
        """Get list of configured ZAP contexts"""
        result = self._make_request("/context/view/contextList/")
        if result["success"]:
            contexts = result["data"]
            if isinstance(contexts, dict) and "contextList" in contexts:
                context_list = contexts["contextList"]
            else:
                context_list = contexts if isinstance(contexts, list) else []
            return {"success": True, "contexts": context_list, "count": len(context_list)}
        return result

    def get_proxy_config(self) -> Dict:
        """Get ZAP proxy configuration"""
        proxy_port_result = self._make_request("/core/view/proxyPort/")
        proxy_host_result = self._make_request("/core/view/proxyHost/")

        proxy_port = "8081"
        proxy_host = "127.0.0.1"

        if proxy_port_result["success"]:
            port_data = proxy_port_result["data"]
            if isinstance(port_data, dict) and "proxyPort" in port_data:
                proxy_port = str(port_data["proxyPort"])
            elif isinstance(port_data, str):
                proxy_port = port_data

        if proxy_host_result["success"]:
            host_data = proxy_host_result["data"]
            if isinstance(host_data, dict) and "proxyHost" in host_data:
                proxy_host = host_data["proxyHost"]
            elif isinstance(host_data, str):
                proxy_host = host_data

        return {
            "success": True,
            "proxy_host": proxy_host,
            "proxy_port": proxy_port,
            "api_url": self.api_url,
            "instructions": {
                "browser_setup": f"Configure browser to use HTTP proxy {proxy_host}:{proxy_port}",
                "certificate": "Install ZAP root CA certificate (available in ZAP UI)",
                "curl_example": f"curl --proxy http://{proxy_host}:{proxy_port} -k https://example.com"
            }
        }
    
    def make_request_and_track(self, url: str, method: str = "GET", headers: Optional[Dict] = None, 
                                data: Optional[Dict] = None, json_data: Optional[Dict] = None,
                                params: Optional[Dict] = None, wait_time: float = 2.0,
                                wait_for_render: bool = False, render_timeout: float = 120.0,
                                mcp_tool_name: Optional[str] = None, mcp_arguments: Optional[Dict] = None) -> Dict:
        """Make a request through ZAP proxy and retrieve captured request/response"""
        debug_info = []  # Track execution path for debugging
        try:
            debug_info.append(f"Entry: wait_for_render={wait_for_render} (type: {type(wait_for_render)}), method={method}")
            # Get initial message count
            initial_count_result = self._make_request("/core/view/numberOfMessages/")
            initial_count = 0
            if initial_count_result["success"]:
                initial_count = int(initial_count_result["data"].get("numberOfMessages", 0))
            
            # Determine proxy port
            proxy_port = self._get_proxy_port()
            proxies = {
                "http": f"http://127.0.0.1:{proxy_port}",
                "https": f"http://127.0.0.1:{proxy_port}"
            }
            
            # Prepare request
            request_kwargs = {
                "proxies": proxies,
                "verify": False,  # Trust ZAP's certificate
                "timeout": 30,
                "allow_redirects": True
            }
            
            if headers:
                request_kwargs["headers"] = headers
            if params:
                request_kwargs["params"] = params
            if data:
                request_kwargs["data"] = data
            if json_data:
                request_kwargs["json"] = json_data
                if not headers or "Content-Type" not in headers:
                    request_kwargs.setdefault("headers", {})["Content-Type"] = "application/json"
            
            # If wait_for_render is True, use headless browser to get fully rendered page
            debug_info.append(f"Check: wait_for_render={wait_for_render}, method={method.upper()}, condition={wait_for_render and method.upper() == 'GET'}")
            logger.info(f"🔍 wait_for_render={wait_for_render}, method={method.upper()}")
            if wait_for_render and method.upper() == "GET":
                debug_info.append("✅ Entering headless browser block")
                logger.info("🚀 Starting headless browser rendering...")
                try:
                    import asyncio
                    from playwright.async_api import async_playwright
                    logger.info("✅ Playwright async API imported successfully")
                    
                    # Determine proxy port
                    proxy_port = self._get_proxy_port()

                    # Extract cookies from ZAP's session history for the domain
                    cookies_to_use = []
                    try:
                        from urllib.parse import urlparse
                        domain = urlparse(url).netloc
                        # Get all messages from ZAP
                        messages_result = self._make_request("/core/view/messages/")
                        if messages_result["success"]:
                            messages = messages_result["data"]
                            if isinstance(messages, list):
                                # Extract cookies from Set-Cookie headers in responses
                                for msg in messages:
                                    msg_url = msg.get("url", "")
                                    if domain in msg_url:
                                        msg_id = msg.get("id", "")
                                        # Get response headers
                                        resp_params = self.params.copy()
                                        resp_params["id"] = msg_id
                                        resp_headers_result = self._make_request("/core/view/responseHeaders/", params=resp_params)
                                        if resp_headers_result["success"]:
                                            headers_text = resp_headers_result["data"].get("responseHeaders", "")
                                            # Parse Set-Cookie headers
                                            for line in headers_text.split("\n"):
                                                if line.strip().startswith("Set-Cookie:"):
                                                    cookie_line = line.replace("Set-Cookie:", "").strip()
                                                    # Parse cookie (name=value; attributes)
                                                    if "=" in cookie_line:
                                                        cookie_parts = cookie_line.split(";")[0].split("=", 1)
                                                        if len(cookie_parts) == 2:
                                                            cookies_to_use.append({
                                                                "name": cookie_parts[0].strip(),
                                                                "value": cookie_parts[1].strip(),
                                                                "domain": domain.split(":")[0],  # Remove port
                                                                "path": "/"
                                                            })
                    except Exception as cookie_error:
                        logger.warning(f"Could not extract cookies from ZAP: {cookie_error}")
                    
                    # Define async function to run Playwright
                    async def run_playwright():
                        async with async_playwright() as p:
                            browser = await p.chromium.launch(headless=True)
                            context_options = {
                                "proxy": {"server": f"http://127.0.0.1:{proxy_port}"},
                                "ignore_https_errors": True
                            }
                            
                            # Add cookies if we found any
                            if cookies_to_use:
                                context_options["storage_state"] = {
                                    "cookies": cookies_to_use,
                                    "origins": []
                                }
                                logger.info(f"✅ Using {len(cookies_to_use)} cookies from ZAP session")
                            
                            context = await browser.new_context(**context_options)
                            page = await context.new_page()
                            
                            # Track all network requests and responses
                            network_requests = []
                            network_responses = []
                            graphql_request_completed = False
                            graphql_responses = []
                            
                            async def handle_request(request):
                                network_requests.append({
                                    "url": request.url,
                                    "method": request.method,
                                    "headers": request.headers
                                })
                            
                            async def handle_response(response):
                                nonlocal graphql_request_completed
                                response_data = {
                                    "url": response.url,
                                    "status": response.status,
                                    "headers": dict(response.headers)
                                }
                                network_responses.append(response_data)
                                
                                # Track GraphQL requests specifically
                                if "/graphql" in response.url:
                                    graphql_request_completed = True
                                    try:
                                        # Try to get response body for GraphQL
                                        response_data["body"] = await response.text()
                                        graphql_responses.append(response_data)
                                        logger.info(f"✅ GraphQL request completed: {response.url} (Status: {response.status})")
                                    except Exception as e:
                                        logger.info(f"✅ GraphQL request completed: {response.url} (Status: {response.status}, body not available: {e})")
                            
                            page.on("request", handle_request)
                            page.on("response", handle_response)
                            
                            # Navigate to URL and wait for DOM to be ready
                            logger.info(f"🌐 Navigating to {url}...")
                            await page.goto(url, wait_until="domcontentloaded", timeout=int(render_timeout * 1000))
                            
                            # Wait for page to be fully loaded (including JavaScript execution)
                            logger.info("⏳ Waiting for page load and JavaScript execution...")
                            await page.wait_for_load_state("load", timeout=int(render_timeout * 1000))
                            
                            # Wait for network to be idle (all initial requests complete)
                            logger.info("⏳ Waiting for network to be idle...")
                            try:
                                await page.wait_for_load_state("networkidle", timeout=int(render_timeout * 1000))
                            except:
                                logger.warning("Network idle timeout, continuing...")
                            
                            # Wait additional time for JavaScript to execute (especially window.onload)
                            await asyncio.sleep(3)
                            
                            # Wait for specific elements if it's a paste page
                            if "pastes" in url.lower():
                                logger.info("📋 Detected paste page, waiting for GraphQL and content...")
                                try:
                                    # Wait for the gallery div to exist
                                    await page.wait_for_selector("#private_gallery, #public_gallery", timeout=int(render_timeout * 1000))
                                    logger.info("✅ Gallery div found")
                                    
                                    # Wait for GraphQL request to complete (up to render_timeout seconds)
                                    logger.info("⏳ Waiting for GraphQL request to complete...")
                                    max_wait = int(render_timeout) - 10  # Leave some buffer for other operations
                                    waited = 0
                                    while not graphql_request_completed and waited < max_wait:
                                        await asyncio.sleep(1)
                                        waited += 1
                                        if waited % 5 == 0:
                                            logger.info(f"⏳ Still waiting for GraphQL... ({waited}/{max_wait}s)")
                                    
                                    if graphql_request_completed:
                                        logger.info(f"✅ GraphQL request completed, found {len(graphql_responses)} GraphQL responses")
                                        # Wait for actual content to be populated in DOM
                                        logger.info("⏳ Waiting for DOM to be updated with paste content...")
                                        
                                        # Use evaluate to check if content exists in the gallery
                                        max_dom_wait = min(30, int(render_timeout) - 5)  # Up to 30 seconds or render_timeout - 5
                                        dom_waited = 0
                                        content_found = False
                                        
                                        while not content_found and dom_waited < max_dom_wait:
                                            # Check if content exists in the gallery
                                            gallery_content = await page.evaluate("""
                                                () => {
                                                    const private = document.querySelector('#private_gallery');
                                                    const public = document.querySelector('#public_gallery');
                                                    const gallery = private || public;
                                                    if (gallery) {
                                                        return gallery.innerHTML.trim().length > 0;
                                                    }
                                                    return false;
                                                }
                                            """)
                                            
                                            if gallery_content:
                                                content_found = True
                                                logger.info("✅ Paste content found in gallery!")
                                                break
                                            
                                            await asyncio.sleep(1)
                                            dom_waited += 1
                                        
                                        if not content_found:
                                            # Try waiting for selectors as fallback
                                            try:
                                                await page.wait_for_selector("#private_gallery .card-header, #public_gallery .card-header, #private_gallery .card-body, #public_gallery .card-body", timeout=int(render_timeout * 1000))
                                                logger.info("✅ Found paste content via selector")
                                            except:
                                                logger.warning("⏳ Content selectors not found, but GraphQL completed")
                                                # Give more time for DOM to update
                                                await asyncio.sleep(5)
                                    else:
                                        logger.warning("⏳ GraphQL request did not complete within timeout")
                                        # Check if content might have loaded anyway
                                        gallery_content = await page.evaluate("""
                                            () => {
                                                const private = document.querySelector('#private_gallery');
                                                const public = document.querySelector('#public_gallery');
                                                const gallery = private || public;
                                                if (gallery) {
                                                    return gallery.innerHTML.trim().length > 0;
                                                }
                                                return false;
                                            }
                                        """)
                                        if gallery_content:
                                            logger.info("✅ Content found even though GraphQL tracking didn't complete")
                                        else:
                                            logger.warning("❌ No content found - GraphQL may have failed or requires authentication")
                                    
                                    # Additional wait to ensure all dynamic content is fully loaded
                                    await asyncio.sleep(3)
                                    
                                    # Final check - wait for any remaining network activity
                                    try:
                                        await page.wait_for_load_state("networkidle", timeout=int(render_timeout * 1000))
                                    except:
                                        pass
                                        
                                except Exception as e:
                                    logger.warning(f"Could not wait for paste content: {e}")
                                    import traceback
                                    logger.warning(traceback.format_exc())
                                    # Continue anyway to get whatever HTML is available
                            
                            # Get fully rendered HTML
                            rendered_html = await page.content()
                            
                            # Get all cookies from the page context (in case new ones were set)
                            page_cookies = await context.cookies()
                            
                            await browser.close()
                            
                            logger.info(f"✅ Captured {len(network_requests)} requests and {len(network_responses)} responses")
                            if graphql_responses:
                                logger.info(f"✅ Captured {len(graphql_responses)} GraphQL responses")
                            
                            return rendered_html, network_requests, network_responses, graphql_responses, page_cookies
                    
                    # Run the async Playwright function
                    # Handle both cases: existing event loop or new one
                    try:
                        loop = asyncio.get_event_loop()
                        if loop.is_running():
                            # If loop is already running, we need to run in a thread with a new event loop
                            import concurrent.futures
                            def run_in_thread():
                                # Create a new event loop for this thread
                                new_loop = asyncio.new_event_loop()
                                asyncio.set_event_loop(new_loop)
                                try:
                                    return new_loop.run_until_complete(run_playwright())
                                finally:
                                    new_loop.close()
                            
                            with concurrent.futures.ThreadPoolExecutor() as executor:
                                future = executor.submit(run_in_thread)
                                rendered_html, network_requests, network_responses, graphql_responses, page_cookies = future.result()
                        else:
                            rendered_html, network_requests, network_responses, graphql_responses, page_cookies = loop.run_until_complete(run_playwright())
                    except RuntimeError:
                        # No event loop exists, create a new one
                        rendered_html, network_requests, network_responses, graphql_responses, page_cookies = asyncio.run(run_playwright())
                    
                    # Create a mock response object with rendered HTML
                    class MockResponse:
                        def __init__(self, html_content, status_code=200):
                            self.text = html_content
                            self.content = html_content.encode('utf-8')
                            self.status_code = status_code
                            self.reason = "OK"
                            self.url = url
                            self.headers = {"Content-Type": "text/html; charset=utf-8"}
                    
                    response = MockResponse(rendered_html, 200)
                    logger.info(f"✅ Page fully rendered via headless browser ({len(rendered_html)} bytes)")
                    
                    # Store network activity and GraphQL responses for inclusion in return value
                    response._network_requests = network_requests
                    response._network_responses = network_responses
                    response._graphql_responses = graphql_responses
                    response._page_cookies = page_cookies
                        
                except ImportError as import_err:
                    debug_info.append(f"❌ ImportError: {import_err}")
                    logger.error(f"❌ Playwright ImportError: {import_err}")
                    logger.warning("Playwright not installed. Install with: pip install playwright && playwright install chromium")
                    logger.warning("Falling back to regular HTTP request...")
                    # Fall through to regular request
                    if method.upper() == "GET":
                        response = requests.get(url, **request_kwargs)
                    elif method.upper() == "POST":
                        response = requests.post(url, **request_kwargs)
                    elif method.upper() == "PUT":
                        response = requests.put(url, **request_kwargs)
                    elif method.upper() == "DELETE":
                        response = requests.delete(url, **request_kwargs)
                    elif method.upper() == "PATCH":
                        response = requests.patch(url, **request_kwargs)
                    else:
                        return {"success": False, "error": f"Unsupported method: {method}"}
                    time.sleep(wait_time)
                except Exception as e:
                    debug_info.append(f"❌ Browser exception: {str(e)}")
                    logger.error(f"❌ Browser rendering failed: {e}")
                    import traceback
                    logger.error(f"Traceback: {traceback.format_exc()}")
                    logger.warning("Falling back to regular HTTP request...")
                    if method.upper() == "GET":
                        response = requests.get(url, **request_kwargs)
                    elif method.upper() == "POST":
                        response = requests.post(url, **request_kwargs)
                    elif method.upper() == "PUT":
                        response = requests.put(url, **request_kwargs)
                    elif method.upper() == "DELETE":
                        response = requests.delete(url, **request_kwargs)
                    elif method.upper() == "PATCH":
                        response = requests.patch(url, **request_kwargs)
                    else:
                        return {"success": False, "error": f"Unsupported method: {method}"}
                    time.sleep(wait_time)
            else:
                debug_info.append("⚠️ Using regular HTTP request (not headless browser)")
                # Make request through ZAP proxy (regular HTTP request)
                if method.upper() == "GET":
                    response = requests.get(url, **request_kwargs)
                elif method.upper() == "POST":
                    response = requests.post(url, **request_kwargs)
                elif method.upper() == "PUT":
                    response = requests.put(url, **request_kwargs)
                elif method.upper() == "DELETE":
                    response = requests.delete(url, **request_kwargs)
                elif method.upper() == "PATCH":
                    response = requests.patch(url, **request_kwargs)
                else:
                    return {"success": False, "error": f"Unsupported method: {method}"}
                
                # Wait for ZAP to process
                time.sleep(wait_time)
            
            # Get new message count
            final_count_result = self._make_request("/core/view/numberOfMessages/")
            final_count = 0
            if final_count_result["success"]:
                final_count = int(final_count_result["data"].get("numberOfMessages", 0))
            
            # Get all messages and find the new one
            messages_result = self._make_request("/core/view/messages/")
            captured_request = None
            captured_response = None
            
            if messages_result["success"]:
                messages = messages_result["data"]
                if isinstance(messages, list) and len(messages) > 0:
                    # Find message matching our URL
                    for msg in reversed(messages):  # Check newest first
                        msg_url = msg.get("url", "")
                        msg_method = msg.get("method", "")
                        if url in msg_url and method.upper() == msg_method.upper():
                            msg_id = msg.get("id", "")
                            
                            # Get full request
                            req_params = self.params.copy()
                            req_params["id"] = msg_id
                            req_result = self._make_request("/core/view/request/", params=req_params)
                            if req_result["success"]:
                                captured_request = req_result["data"].get("request", "")
                            
                            # Get full response
                            resp_result = self._make_request("/core/view/response/", params=req_params)
                            if resp_result["success"]:
                                captured_response = resp_result["data"].get("response", "")
                            
                            break
            
            # Prepare log data
            timestamp = datetime.now().isoformat()
            log_data = {
                "timestamp": timestamp,
                "mcp_tool": {
                    "name": mcp_tool_name or "make_request_and_track",
                    "server": "owasp-zap-security",
                    "arguments": mcp_arguments or {
                        "url": url,
                        "method": method,
                        "headers": headers,
                        "data": data,
                        "json": json_data,
                        "params": params,
                        "wait_time": wait_time
                    },
                    "called_via": "MCP" if mcp_tool_name else "Direct"
                },
                "url": url,
                "method": method.upper(),
                "request": {
                    "headers": dict(request_kwargs.get("headers", {})),
                    "data": data,
                    "json": json_data,
                    "params": params,
                    "full_request": captured_request
                },
                "response": {
                    "status_code": response.status_code,
                    "status_reason": response.reason,
                    "url": response.url,
                    "headers": dict(response.headers),
                    "body": response.text,
                    "body_size": len(response.content),
                    "full_response": captured_response
                },
                "zap_capture": {
                    "messages_before": initial_count,
                    "messages_after": final_count,
                    "new_messages": final_count - initial_count,
                    "captured": captured_request is not None and captured_response is not None
                }
            }
            
            # Save to log file
            try:
                # Create filename from URL and timestamp
                url_safe = url.replace("https://", "").replace("http://", "").replace("/", "_").replace("?", "_").replace("&", "_")
                url_safe = "".join(c for c in url_safe if c.isalnum() or c in "._-")[:100]  # Limit length
                timestamp_safe = timestamp.replace(":", "-").replace(".", "-")
                filename = f"{timestamp_safe}_{method.upper()}_{url_safe}.json"
                log_file = LOGS_DIR / filename
                
                with open(log_file, 'w', encoding='utf-8') as f:
                    json.dump(log_data, f, indent=2, ensure_ascii=False)
                
                logger.info(f"📝 Log saved to: {log_file}")
                
                # Also create a human-readable text log
                text_log_file = LOGS_DIR / f"{timestamp_safe}_{method.upper()}_{url_safe}.txt"
                with open(text_log_file, 'w', encoding='utf-8') as f:
                    f.write("=" * 80 + "\n")
                    f.write(f"REQUEST/RESPONSE LOG - {timestamp}\n")
                    f.write("=" * 80 + "\n\n")
                    
                    f.write("MCP TOOL INFO:\n")
                    f.write("-" * 80 + "\n")
                    f.write(f"Tool Name: {log_data['mcp_tool']['name']}\n")
                    f.write(f"MCP Server: {log_data['mcp_tool']['server']}\n")
                    f.write(f"Called Via: {log_data['mcp_tool']['called_via']}\n")
                    f.write(f"\nTool Arguments:\n")
                    for key, value in log_data['mcp_tool']['arguments'].items():
                        if value is not None:
                            if isinstance(value, dict):
                                f.write(f"  {key}:\n")
                                for k, v in value.items():
                                    f.write(f"    {k}: {v}\n")
                            else:
                                f.write(f"  {key}: {value}\n")
                    f.write("\n" + "=" * 80 + "\n")
                    
                    f.write("REQUEST:\n")
                    f.write("-" * 80 + "\n")
                    f.write(f"Method: {method.upper()}\n")
                    f.write(f"URL: {url}\n")
                    f.write(f"\nHeaders:\n")
                    for key, value in log_data["request"]["headers"].items():
                        f.write(f"  {key}: {value}\n")
                    if data:
                        f.write(f"\nData:\n")
                        for key, value in data.items():
                            f.write(f"  {key}: {value}\n")
                    if json_data:
                        f.write(f"\nJSON:\n{json.dumps(json_data, indent=2)}\n")
                    if captured_request:
                        f.write(f"\nFull Request:\n{captured_request}\n")
                    
                    f.write("\n" + "=" * 80 + "\n")
                    f.write("RESPONSE:\n")
                    f.write("-" * 80 + "\n")
                    f.write(f"Status: {response.status_code} {response.reason}\n")
                    f.write(f"URL: {response.url}\n")
                    f.write(f"\nHeaders:\n")
                    for key, value in log_data["response"]["headers"].items():
                        f.write(f"  {key}: {value}\n")
                    f.write(f"\nBody (Complete):\n{response.text}\n")
                    if captured_response:
                        f.write(f"\nFull Response from ZAP (Complete):\n{captured_response}\n")
                    
                    f.write("\n" + "=" * 80 + "\n")
                    f.write("ZAP CAPTURE INFO:\n")
                    f.write("-" * 80 + "\n")
                    f.write(f"Messages before: {initial_count}\n")
                    f.write(f"Messages after: {final_count}\n")
                    f.write(f"New messages: {final_count - initial_count}\n")
                    f.write(f"Captured: {log_data['zap_capture']['captured']}\n")
                
                logger.info(f"📝 Text log saved to: {text_log_file}")
                
                # Also save as standalone HTML file if response is HTML
                if response.headers.get('Content-Type', '').startswith('text/html'):
                    html_file = LOGS_DIR / f"{timestamp_safe}_{method.upper()}_{url_safe}.html"
                    try:
                        with open(html_file, 'w', encoding='utf-8') as f:
                            f.write(response.text)
                        logger.info(f"📝 HTML file saved to: {html_file}")
                    except Exception as html_error:
                        logger.warning(f"Failed to save HTML file: {html_error}")
                
            except Exception as log_error:
                logger.error(f"Failed to save log: {log_error}")
                import traceback
                logger.error(traceback.format_exc())
                # Set log_file variables to None if they weren't created
                if 'log_file' not in locals():
                    log_file = None
                if 'text_log_file' not in locals():
                    text_log_file = None
            
            # Determine log file paths for return
            log_file_path = None
            text_log_file_path = None
            if 'log_file' in locals() and log_file and log_file.exists():
                log_file_path = str(log_file)
            if 'text_log_file' in locals() and text_log_file and text_log_file.exists():
                text_log_file_path = str(text_log_file)
            
            # Build return value
            result = {
                "success": True,
                "response_status": response.status_code,
                "response_url": response.url,
                "response_headers": dict(response.headers),
                "response_body": response.text,  # Complete response (no truncation)
                "response_size": len(response.content),
                "captured_request": captured_request,
                "captured_response": captured_response,
                "messages_before": initial_count,
                "messages_after": final_count,
                "new_messages": final_count - initial_count,
                "log_file": log_file_path,
                "text_log_file": text_log_file_path,
                "logs_directory": str(LOGS_DIR),
                "note": "Complete response saved to log files (JSON and TXT)" if log_file_path else f"Logs directory: {LOGS_DIR}",
                "debug_info": debug_info  # Add debug info to see execution path
            }
            
            # Add network activity if available (from headless browser)
            if hasattr(response, '_network_requests'):
                result["network_requests"] = response._network_requests
                result["network_responses"] = response._network_responses
                result["graphql_responses"] = response._graphql_responses
                result["page_cookies"] = response._page_cookies
                result["note"] = "Complete response with network activity saved to log files (JSON, TXT, and HTML)"
            
            return result
            
        except Exception as e:
            logger.error(f"Error in make_request_and_track: {e}")
            return {"success": False, "error": str(e)}

    def get_history(self, base_url: Optional[str] = None, start: int = 0, count: int = 100) -> Dict:
        """Get HTTP request/response history from ZAP

        Essential for:
        - IDOR testing: Compare what different users see
        - SSRF detection: See if server made internal requests
        - Debugging: Understand application flow

        Args:
            base_url: Filter by base URL (optional)
            start: Starting index for pagination (default: 0)
            count: Maximum number of messages to return (default: 100, max: 1000)

        Returns:
            Dict with success status and list of messages with request/response details
        """
        try:
            # Get all messages
            messages_result = self._make_request("/core/view/messages/", params={
                "baseurl": base_url if base_url else "",
                "start": str(start),
                "count": str(min(count, 1000))
            })

            if not messages_result["success"]:
                return messages_result

            messages = messages_result["data"]
            if not isinstance(messages, list):
                if isinstance(messages, dict) and "messages" in messages:
                    messages = messages["messages"]
                else:
                    return {"success": False, "error": "Unexpected messages format"}

            # Enrich messages with full request/response details
            detailed_messages = []
            for msg in messages[:count]:  # Limit to requested count
                msg_id = msg.get("id", "")

                # Get request details
                req_params = self.params.copy()
                req_params["id"] = msg_id
                request_result = self._make_request("/core/view/requestHeader/", params=req_params)
                request_body_result = self._make_request("/core/view/requestBody/", params=req_params)

                # Get response details
                response_result = self._make_request("/core/view/responseHeader/", params=req_params)
                response_body_result = self._make_request("/core/view/responseBody/", params=req_params)

                detailed_msg = {
                    "id": msg_id,
                    "url": msg.get("url", ""),
                    "method": msg.get("method", ""),
                    "status_code": msg.get("code", ""),
                    "timestamp": msg.get("timestamp", ""),
                    "request_header": request_result.get("data", {}).get("requestHeader", "") if request_result["success"] else "",
                    "request_body": request_body_result.get("data", {}).get("requestBody", "") if request_body_result["success"] else "",
                    "response_header": response_result.get("data", {}).get("responseHeader", "") if response_result["success"] else "",
                    "response_body": response_body_result.get("data", {}).get("responseBody", "") if response_body_result["success"] else ""
                }
                detailed_messages.append(detailed_msg)

            # Check if there are more messages
            total_result = self._make_request("/core/view/numberOfMessages/")
            total_messages = 0
            if total_result["success"]:
                total_messages = int(total_result["data"].get("numberOfMessages", 0))

            has_more = (start + count) < total_messages

            return {
                "success": True,
                "messages": detailed_messages,
                "total_count": total_messages,
                "returned_count": len(detailed_messages),
                "start": start,
                "has_more": has_more
            }
        except Exception as e:
            logger.error(f"Error getting history: {e}")
            return {"success": False, "error": str(e)}

    def send_concurrent_requests(self, url: str, method: str = "GET", count: int = 10,
                                  headers: Optional[Dict] = None, data: Optional[Dict] = None,
                                  json_data: Optional[Dict] = None, params: Optional[Dict] = None) -> Dict:
        """Send multiple identical HTTP requests concurrently

        Essential for:
        - Race condition testing (gift cards, coupons, transfers)
        - Testing for TOCTOU (Time-of-Check to Time-of-Use) vulnerabilities
        - Load testing specific endpoints

        Args:
            url: Target URL
            method: HTTP method (GET, POST, etc.)
            count: Number of concurrent requests to send (default: 10, max: 50)
            headers: HTTP headers (optional)
            data: Form data for POST/PUT (optional)
            json_data: JSON data for POST/PUT (optional)
            params: URL parameters (optional)

        Returns:
            Dict with list of responses and timing information
        """
        import threading
        import time as time_module

        try:
            if count > 50:
                return {"success": False, "error": "Maximum 50 concurrent requests allowed"}

            proxy_port = self._get_proxy_port()
            proxies = {
                "http": f"http://127.0.0.1:{proxy_port}",
                "https": f"http://127.0.0.1:{proxy_port}"
            }

            # Prepare request kwargs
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
            if data:
                request_kwargs["data"] = data
            if json_data:
                request_kwargs["json"] = json_data

            # Store results with thread-safe list
            results = []
            results_lock = threading.Lock()
            start_time = time_module.time()

            def make_request(index):
                try:
                    req_start = time_module.time()
                    if method.upper() == "GET":
                        response = requests.get(url, **request_kwargs)
                    elif method.upper() == "POST":
                        response = requests.post(url, **request_kwargs)
                    elif method.upper() == "PUT":
                        response = requests.put(url, **request_kwargs)
                    elif method.upper() == "DELETE":
                        response = requests.delete(url, **request_kwargs)
                    elif method.upper() == "PATCH":
                        response = requests.patch(url, **request_kwargs)
                    else:
                        with results_lock:
                            results.append({
                                "index": index,
                                "success": False,
                                "error": f"Unsupported method: {method}"
                            })
                        return

                    req_end = time_module.time()

                    with results_lock:
                        results.append({
                            "index": index,
                            "success": True,
                            "status_code": response.status_code,
                            "response_time_ms": round((req_end - req_start) * 1000, 2),
                            "content_length": len(response.content),
                            "response_body": response.text[:1000]  # First 1000 chars
                        })
                except Exception as e:
                    with results_lock:
                        results.append({
                            "index": index,
                            "success": False,
                            "error": str(e)
                        })

            # Create and start threads
            threads = []
            for i in range(count):
                t = threading.Thread(target=make_request, args=(i,))
                threads.append(t)

            # Start all threads simultaneously
            for t in threads:
                t.start()

            # Wait for all to complete
            for t in threads:
                t.join()

            end_time = time_module.time()
            total_time = end_time - start_time

            # Analyze results
            successful = sum(1 for r in results if r.get("success", False))
            failed = count - successful

            # Detect potential race condition vulnerability
            status_codes = [r.get("status_code") for r in results if r.get("success", False)]
            success_count = sum(1 for code in status_codes if code in [200, 201, 204])

            race_condition_warning = ""
            if success_count > 1 and method.upper() in ["POST", "PUT", "DELETE"]:
                race_condition_warning = f"⚠️  POTENTIAL RACE CONDITION: {success_count} requests succeeded when typically only 1 should (e.g., gift card redemption, coupon use)"

            return {
                "success": True,
                "url": url,
                "method": method,
                "concurrent_requests": count,
                "successful": successful,
                "failed": failed,
                "total_time_seconds": round(total_time, 2),
                "results": sorted(results, key=lambda x: x.get("index", 0)),
                "analysis": {
                    "success_responses": success_count,
                    "status_code_distribution": {str(code): status_codes.count(code) for code in set(status_codes)},
                    "race_condition_warning": race_condition_warning
                }
            }
        except Exception as e:
            logger.error(f"Error in send_concurrent_requests: {e}")
            return {"success": False, "error": str(e)}

    # Session storage for multi-user testing (in-memory storage)
    _sessions = {}

    def store_session(self, session_name: str, token: str, user_info: Optional[Dict] = None) -> Dict:
        """Store an authentication session for multi-user testing

        Essential for:
        - IDOR testing: Test access with different user sessions
        - Broken access control: Verify authorization across users
        - Privilege escalation testing: Compare admin vs regular user

        Args:
            session_name: Identifier for this session (e.g., "user1", "admin", "guest")
            token: Authentication token (JWT, session token, etc.)
            user_info: Optional dict with user details (username, role, etc.)

        Returns:
            Dict with success status and stored session info
        """
        try:
            ZAPClient._sessions[session_name] = {
                "token": token,
                "user_info": user_info or {},
                "created_at": datetime.now().isoformat()
            }

            return {
                "success": True,
                "message": f"Session '{session_name}' stored successfully",
                "session_name": session_name,
                "stored_sessions": list(ZAPClient._sessions.keys())
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    def get_session(self, session_name: str) -> Dict:
        """Retrieve a stored authentication session

        Args:
            session_name: Identifier of the session to retrieve

        Returns:
            Dict with session details (token, user_info)
        """
        if session_name not in ZAPClient._sessions:
            return {
                "success": False,
                "error": f"Session '{session_name}' not found",
                "available_sessions": list(ZAPClient._sessions.keys())
            }

        session = ZAPClient._sessions[session_name]
        return {
            "success": True,
            "session_name": session_name,
            "token": session["token"],
            "user_info": session.get("user_info", {}),
            "created_at": session.get("created_at", "")
        }

    def list_sessions(self) -> Dict:
        """List all stored authentication sessions

        Returns:
            Dict with list of session names and details
        """
        return {
            "success": True,
            "sessions": {
                name: {
                    "user_info": session.get("user_info", {}),
                    "created_at": session.get("created_at", ""),
                    "token_preview": session["token"][:20] + "..." if len(session["token"]) > 20 else session["token"]
                }
                for name, session in ZAPClient._sessions.items()
            },
            "total_count": len(ZAPClient._sessions)
        }

    def compare_responses(self, response1: Dict, response2: Dict, comparison_name: str = "") -> Dict:
        """Compare two HTTP responses to detect authorization issues

        Essential for:
        - IDOR detection: Compare what user1 vs user2 sees for same resource
        - Broken access control: Verify if unauthorized access returns same data
        - Business logic flaws: Check if price/quantity manipulation is validated

        Args:
            response1: First response dict (from make_request_and_track or get_history)
            response2: Second response dict to compare against
            comparison_name: Optional name for this comparison (e.g., "user1_vs_user2_access")

        Returns:
            Dict with detailed comparison results and security assessment
        """
        try:
            # Extract response details
            def extract_response(resp):
                if isinstance(resp, dict):
                    return {
                        "status_code": resp.get("status_code", resp.get("status", "")),
                        "body": resp.get("response_body", resp.get("content", resp.get("text", ""))),
                        "headers": resp.get("response_header", resp.get("headers", "")),
                        "url": resp.get("url", "")
                    }
                return {"status_code": "", "body": "", "headers": "", "url": ""}

            r1 = extract_response(response1)
            r2 = extract_response(response2)

            # Compare status codes
            status_match = r1["status_code"] == r2["status_code"]

            # Compare body content
            body1 = str(r1["body"])
            body2 = str(r2["body"])
            body_match = body1 == body2
            body_similarity = len(set(body1) & set(body2)) / max(len(set(body1)), len(set(body2)), 1) * 100 if body1 or body2 else 100

            # Compare content length
            len1 = len(body1)
            len2 = len(body2)
            size_diff_percent = abs(len1 - len2) / max(len1, len2, 1) * 100 if len1 or len2 else 0

            # Security assessment
            security_issue = None
            if status_match and r1["status_code"] in [200, "200"] and body_match:
                security_issue = "⚠️  POTENTIAL IDOR: Both requests returned identical successful responses (possible authorization bypass)"
            elif status_match and r1["status_code"] in [200, "200"] and body_similarity > 90:
                security_issue = f"⚠️  POTENTIAL IDOR: Both requests returned similar successful responses ({body_similarity:.1f}% similar)"
            elif r1["status_code"] in [200, "200"] and r2["status_code"] in [403, "403", 401, "401"]:
                security_issue = "✅ PROPER AUTHORIZATION: Second request was denied (403/401) while first succeeded"
            elif r1["status_code"] in [403, "403", 401, "401"] and r2["status_code"] in [403, "403", 401, "401"]:
                security_issue = "✅ PROPER AUTHORIZATION: Both requests properly denied"

            return {
                "success": True,
                "comparison_name": comparison_name,
                "status_codes_match": status_match,
                "response1": {
                    "status_code": r1["status_code"],
                    "content_length": len1,
                    "url": r1["url"]
                },
                "response2": {
                    "status_code": r2["status_code"],
                    "content_length": len2,
                    "url": r2["url"]
                },
                "body_match": body_match,
                "body_similarity_percent": round(body_similarity, 2),
                "size_difference_percent": round(size_diff_percent, 2),
                "security_assessment": security_issue,
                "recommendation": "Manually review both responses if similarity is high but authorization should differ"
            }
        except Exception as e:
            logger.error(f"Error comparing responses: {e}")
            return {"success": False, "error": str(e)}

    def jwt_analyze(self, token: str, test_attacks: bool = True) -> Dict:
        """Analyze JWT token for security vulnerabilities"""
        try:
            import base64
            import json

            result = {
                "success": True,
                "token_provided": token[:20] + "..." if len(token) > 20 else token,
                "decoded": {},
                "vulnerabilities": [],
                "attack_vectors": []
            }

            # Decode JWT
            parts = token.split('.')
            if len(parts) != 3:
                return {"success": False, "error": "Invalid JWT format (must have 3 parts: header.payload.signature)"}

            # Decode header
            try:
                # Add padding if needed
                header_b64 = parts[0] + '=' * (4 - len(parts[0]) % 4)
                header_decoded = base64.urlsafe_b64decode(header_b64).decode('utf-8')
                result["decoded"]["header"] = json.loads(header_decoded)
            except Exception as e:
                return {"success": False, "error": f"Failed to decode header: {e}"}

            # Decode payload
            try:
                payload_b64 = parts[1] + '=' * (4 - len(parts[1]) % 4)
                payload_decoded = base64.urlsafe_b64decode(payload_b64).decode('utf-8')
                result["decoded"]["payload"] = json.loads(payload_decoded)
            except Exception as e:
                return {"success": False, "error": f"Failed to decode payload: {e}"}

            result["decoded"]["signature"] = parts[2]

            # Security Analysis
            header = result["decoded"]["header"]
            payload = result["decoded"]["payload"]

            # Check algorithm
            alg = header.get("alg", "").upper()
            if alg == "NONE":
                result["vulnerabilities"].append({
                    "severity": "CRITICAL",
                    "issue": "Algorithm 'none' - No signature verification",
                    "impact": "JWT can be forged without signature",
                    "cwe": "CWE-347",
                    "remediation": "Never accept 'none' algorithm. Enforce signature verification."
                })
            elif alg in ["HS256", "HS384", "HS512"]:
                result["vulnerabilities"].append({
                    "severity": "MEDIUM",
                    "issue": f"Symmetric algorithm '{alg}' used",
                    "impact": "If secret is weak, JWT can be cracked via brute-force",
                    "remediation": "Use strong secrets (256+ bits) or switch to RS256 for public key cryptography"
                })

            # Check for sensitive data in payload
            sensitive_fields = ["password", "ssn", "credit_card", "secret", "api_key", "private_key"]
            for field in sensitive_fields:
                if any(field in str(k).lower() for k in payload.keys()):
                    result["vulnerabilities"].append({
                        "severity": "HIGH",
                        "issue": f"Sensitive data '{field}' found in payload",
                        "impact": "JWT payload is NOT encrypted, only base64 encoded (anyone can decode)",
                        "remediation": "Never store sensitive data in JWT payload. Use server-side sessions."
                    })

            # Check expiration
            if "exp" not in payload:
                result["vulnerabilities"].append({
                    "severity": "MEDIUM",
                    "issue": "No expiration time (exp) claim",
                    "impact": "JWT never expires (infinite lifetime vulnerability)",
                    "remediation": "Always set 'exp' claim with reasonable expiration (15-60 minutes)"
                })

            # Generate attack vectors if requested
            if test_attacks:
                # alg:none attack
                none_header = base64.urlsafe_b64encode(
                    json.dumps({"alg": "none", "typ": "JWT"}).encode()
                ).decode().rstrip('=')
                none_token = f"{none_header}.{parts[1]}."
                result["attack_vectors"].append({
                    "attack": "Algorithm Confusion: alg=none bypass",
                    "payload": none_token,
                    "description": "Try removing signature verification by setting algorithm to 'none'",
                    "testing": "Send this token instead of original - if accepted, critical vulnerability exists"
                })

                # RS256 to HS256 confusion
                if alg.startswith("RS"):
                    hs_header = header.copy()
                    hs_header["alg"] = "HS256"
                    hs_header_encoded = base64.urlsafe_b64encode(
                        json.dumps(hs_header).encode()
                    ).decode().rstrip('=')
                    result["attack_vectors"].append({
                        "attack": "Algorithm confusion (RS256 → HS256)",
                        "payload": f"{hs_header_encoded}.{parts[1]}.MODIFIED_SIGNATURE",
                        "description": "Try using public key as HMAC secret (JWT library confusion attack)",
                        "testing": "If server uses public key as HMAC secret, you can forge tokens"
                    })

                # Payload manipulation
                modified_payload = payload.copy()
                if "role" in modified_payload:
                    modified_payload["role"] = "admin"
                elif "admin" in modified_payload:
                    modified_payload["admin"] = True
                elif "user_id" in modified_payload:
                    modified_payload["user_id"] = 1  # Try to become user 1 (often admin)

                modified_payload_encoded = base64.urlsafe_b64encode(
                    json.dumps(modified_payload).encode()
                ).decode().rstrip('=')

                result["attack_vectors"].append({
                    "attack": "Privilege escalation via payload manipulation",
                    "payload": f"{parts[0]}.{modified_payload_encoded}.{parts[2]}",
                    "description": "Modify claims to escalate privileges (will fail if signature is verified)",
                    "testing": "If signature verification is broken, this grants admin access"
                })

            return result

        except Exception as e:
            logger.error(f"JWT analysis error: {e}")
            return {"success": False, "error": str(e)}

    def analyze_cookies(self, url: Optional[str] = None, cookies: Optional[Dict] = None) -> Dict:
        """Analyze cookie security attributes"""
        try:
            result = {
                "success": True,
                "cookies_analyzed": [],
                "vulnerabilities": [],
                "security_score": 100,
                "overall_assessment": ""
            }

            # Get cookies from URL if provided
            if url:
                try:
                    proxy_port = self._get_proxy_port()
                    proxies = {
                        'http': f'http://127.0.0.1:{proxy_port}',
                        'https': f'http://127.0.0.1:{proxy_port}'
                    }
                    resp = requests.get(url, proxies=proxies, verify=False, timeout=10)

                    # Analyze Set-Cookie headers
                    set_cookie_headers = resp.raw.headers.getlist('Set-Cookie') if hasattr(resp.raw.headers, 'getlist') else []

                    if not set_cookie_headers:
                        # Fallback: parse from cookies object
                        for cookie in resp.cookies:
                            cookie_analysis = {
                                "name": cookie.name,
                                "value_length": len(cookie.value),
                                "domain": cookie.domain,
                                "path": cookie.path,
                                "httponly": cookie.has_nonstandard_attr('HttpOnly'),
                                "secure": cookie.secure,
                                "samesite": cookie.get_nonstandard_attr('SameSite', ''),
                                "issues": []
                            }

                            # Check for vulnerabilities
                            if not cookie_analysis["httponly"]:
                                cookie_analysis["issues"].append({
                                    "severity": "MEDIUM",
                                    "issue": "Missing HttpOnly flag",
                                    "impact": "Cookie accessible via JavaScript (XSS can steal this cookie)",
                                    "cwe": "CWE-1004",
                                    "remediation": "Add HttpOnly flag: Set-Cookie: name=value; HttpOnly"
                                })
                                result["security_score"] -= 15

                            if not cookie_analysis["secure"] and url.startswith("https"):
                                cookie_analysis["issues"].append({
                                    "severity": "MEDIUM",
                                    "issue": "Missing Secure flag on HTTPS site",
                                    "impact": "Cookie can be transmitted over unencrypted HTTP",
                                    "cwe": "CWE-614",
                                    "remediation": "Add Secure flag: Set-Cookie: name=value; Secure"
                                })
                                result["security_score"] -= 15

                            if not cookie_analysis["samesite"]:
                                cookie_analysis["issues"].append({
                                    "severity": "MEDIUM",
                                    "issue": "Missing SameSite attribute",
                                    "impact": "Vulnerable to CSRF attacks (cookie sent with cross-site requests)",
                                    "cwe": "CWE-352",
                                    "remediation": "Add SameSite=Strict or SameSite=Lax"
                                })
                                result["security_score"] -= 10

                            # Check session token entropy
                            if any(keyword in cookie.name.lower() for keyword in ["session", "sess", "token", "auth"]):
                                if cookie_analysis["value_length"] < 32:
                                    cookie_analysis["issues"].append({
                                        "severity": "HIGH",
                                        "issue": f"Short session token ({cookie_analysis['value_length']} characters)",
                                        "impact": "Predictable session tokens (brute-force/guessing risk)",
                                        "cwe": "CWE-331",
                                        "remediation": "Use cryptographically secure random tokens (128+ bits, 32+ characters)"
                                    })
                                    result["security_score"] -= 20

                            result["cookies_analyzed"].append(cookie_analysis)

                except Exception as e:
                    return {"success": False, "error": f"Failed to fetch cookies from URL: {e}"}

            elif cookies:
                # Analyze provided cookies dict
                for name, value in cookies.items():
                    cookie_analysis = {
                        "name": name,
                        "value_length": len(str(value)),
                        "issues": []
                    }

                    # Check token entropy
                    if len(str(value)) < 32 and any(keyword in name.lower() for keyword in ["session", "token", "auth"]):
                        cookie_analysis["issues"].append({
                            "severity": "HIGH",
                            "issue": "Weak session token entropy",
                            "impact": "Session tokens may be predictable or brute-forceable",
                            "remediation": "Generate cryptographically secure random tokens"
                        })
                        result["security_score"] -= 20

                    result["cookies_analyzed"].append(cookie_analysis)

            else:
                return {"success": False, "error": "Must provide either 'url' or 'cookies' parameter"}

            # Overall assessment
            result["security_score"] = max(0, result["security_score"])

            if result["security_score"] >= 80:
                result["overall_assessment"] = "✅ GOOD - Cookie security is adequate"
            elif result["security_score"] >= 50:
                result["overall_assessment"] = "⚠️  MODERATE - Several cookie security issues found"
            else:
                result["overall_assessment"] = "❌ POOR - Critical cookie security issues"

            return result

        except Exception as e:
            logger.error(f"Cookie analysis error: {e}")
            return {"success": False, "error": str(e)}

    def test_security_headers(self, url: str) -> Dict:
        """Test HTTP security headers"""
        try:
            proxy_port = self._get_proxy_port()
            proxies = {
                'http': f'http://127.0.0.1:{proxy_port}',
                'https': f'http://127.0.0.1:{proxy_port}'
            }

            resp = requests.get(url, proxies=proxies, verify=False, timeout=10)
            headers = {k.lower(): v for k, v in resp.headers.items()}

            result = {
                "success": True,
                "url": url,
                "headers_found": [],
                "headers_missing": [],
                "vulnerabilities": [],
                "security_score": 100,
                "grade": ""
            }

            # Required security headers
            security_headers_check = {
                "content-security-policy": {
                    "severity": "HIGH",
                    "impact": "No XSS protection via CSP - inline scripts can execute",
                    "penalty": 25,
                    "cwe": "CWE-79",
                    "remediation": "Content-Security-Policy: default-src 'self'; script-src 'self'"
                },
                "x-frame-options": {
                    "severity": "MEDIUM",
                    "impact": "Vulnerable to clickjacking attacks (iframe embedding allowed)",
                    "penalty": 15,
                    "cwe": "CWE-1021",
                    "remediation": "X-Frame-Options: DENY or SAMEORIGIN"
                },
                "x-content-type-options": {
                    "severity": "MEDIUM",
                    "impact": "Vulnerable to MIME sniffing attacks",
                    "penalty": 10,
                    "cwe": "CWE-16",
                    "remediation": "X-Content-Type-Options: nosniff"
                },
                "strict-transport-security": {
                    "severity": "HIGH" if url.startswith("https") else "LOW",
                    "impact": "HTTPS not enforced - downgrade attacks possible",
                    "penalty": 20 if url.startswith("https") else 5,
                    "cwe": "CWE-319",
                    "remediation": "Strict-Transport-Security: max-age=31536000; includeSubDomains"
                },
                "referrer-policy": {
                    "severity": "LOW",
                    "impact": "Referrer information leakage to external sites",
                    "penalty": 5,
                    "cwe": "CWE-200",
                    "remediation": "Referrer-Policy: strict-origin-when-cross-origin"
                },
                "permissions-policy": {
                    "severity": "LOW",
                    "impact": "No feature restrictions defined (camera, microphone, geolocation)",
                    "penalty": 5,
                    "cwe": "CWE-266",
                    "remediation": "Permissions-Policy: camera=(), microphone=(), geolocation=()"
                }
            }

            for header_name, config in security_headers_check.items():
                if header_name in headers:
                    result["headers_found"].append({
                        "header": header_name,
                        "value": headers[header_name],
                        "status": "✅ Present"
                    })
                else:
                    result["headers_missing"].append({
                        "header": header_name,
                        "severity": config["severity"],
                        "impact": config["impact"]
                    })
                    result["security_score"] -= config["penalty"]
                    result["vulnerabilities"].append({
                        "type": f"Missing {header_name}",
                        "severity": config["severity"],
                        "impact": config["impact"],
                        "cwe": config["cwe"],
                        "remediation": config["remediation"]
                    })

            # Check for information disclosure
            disclosure_headers = {
                "server": "Server technology/version",
                "x-powered-by": "Backend framework",
                "x-aspnet-version": "ASP.NET version"
            }

            for header, description in disclosure_headers.items():
                if header in headers:
                    result["vulnerabilities"].append({
                        "type": f"Information Disclosure: {header}",
                        "severity": "LOW",
                        "impact": f"{description} revealed: {headers[header]}",
                        "value": headers[header],
                        "cwe": "CWE-200",
                        "remediation": f"Remove or obfuscate '{header}' header"
                    })
                    result["security_score"] -= 3

            # Final score and grade
            result["security_score"] = max(0, result["security_score"])

            if result["security_score"] >= 90:
                result["grade"] = "A - Excellent security headers"
            elif result["security_score"] >= 75:
                result["grade"] = "B - Good security headers"
            elif result["security_score"] >= 50:
                result["grade"] = "C - Fair security headers"
            elif result["security_score"] >= 25:
                result["grade"] = "D - Poor security headers"
            else:
                result["grade"] = "F - Critical security header issues"

            return result

        except Exception as e:
            logger.error(f"Security headers test error: {e}")
            return {"success": False, "error": str(e)}

    def fingerprint_technology(self, url: str) -> Dict:
        """Fingerprint web technologies (basic implementation)"""
        try:
            proxy_port = self._get_proxy_port()
            proxies = {'http': f'http://127.0.0.1:{proxy_port}', 'https': f'http://127.0.0.1:{proxy_port}'}
            resp = requests.get(url, proxies=proxies, verify=False, timeout=10)

            result = {"success": True, "url": url, "technologies": []}

            # Basic detection from headers
            if "Server" in resp.headers:
                result["technologies"].append({"category": "Web Server", "name": resp.headers["Server"], "confidence": "HIGH"})
            if "X-Powered-By" in resp.headers:
                result["technologies"].append({"category": "Framework", "name": resp.headers["X-Powered-By"], "confidence": "HIGH"})

            return result
        except Exception as e:
            return {"success": False, "error": str(e)}

    def test_csp(self, url: Optional[str] = None, csp_header: Optional[str] = None) -> Dict:
        """Analyze Content Security Policy (basic implementation)"""
        try:
            if url and not csp_header:
                proxy_port = self._get_proxy_port()
                proxies = {'http': f'http://127.0.0.1:{proxy_port}', 'https': f'http://127.0.0.1:{proxy_port}'}
                resp = requests.get(url, proxies=proxies, verify=False, timeout=10)
                csp_header = resp.headers.get("Content-Security-Policy", "")

            if not csp_header:
                return {"success": True, "csp_present": False, "vulnerabilities": [{"severity": "HIGH", "issue": "No CSP header"}]}

            result = {"success": True, "csp_present": True, "csp_header": csp_header, "vulnerabilities": []}

            # Check for unsafe directives
            if "'unsafe-inline'" in csp_header:
                result["vulnerabilities"].append({"severity": "HIGH", "issue": "unsafe-inline allowed", "impact": "Inline scripts can execute (XSS risk)"})
            if "'unsafe-eval'" in csp_header:
                result["vulnerabilities"].append({"severity": "HIGH", "issue": "unsafe-eval allowed", "impact": "eval() can be used (XSS risk)"})

            return result
        except Exception as e:
            return {"success": False, "error": str(e)}

    def test_cors(self, url: str, test_origins: List[str]) -> Dict:
        """Test CORS misconfiguration"""
        try:
            proxy_port = self._get_proxy_port()
            proxies = {'http': f'http://127.0.0.1:{proxy_port}', 'https': f'http://127.0.0.1:{proxy_port}'}

            result = {"success": True, "url": url, "vulnerabilities": []}

            for origin in test_origins:
                headers = {"Origin": origin}
                resp = requests.get(url, headers=headers, proxies=proxies, verify=False, timeout=10)

                acao = resp.headers.get("Access-Control-Allow-Origin")
                if acao == "*":
                    result["vulnerabilities"].append({"severity": "MEDIUM", "issue": "Wildcard CORS (*)", "impact": "Any origin can access resources"})
                elif acao == origin:
                    result["vulnerabilities"].append({"severity": "MEDIUM", "issue": f"Reflected origin: {origin}", "impact": "Dynamic CORS allows any origin"})

            return result
        except Exception as e:
            return {"success": False, "error": str(e)}

    def generate_payloads(self, vulnerability_type: str, database_type: str, encoding: str) -> Dict:
        """Generate vulnerability payloads"""
        payloads = {
            "sqli": ["' OR '1'='1' --", "' UNION SELECT NULL--", "1' AND SLEEP(5)--"],
            "xss": ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "\"><svg/onload=alert(1)>"],
            "ssrf": ["http://127.0.0.1", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"],
            "command_injection": ["; ls -la", "| whoami", "& dir"],
            "path_traversal": ["../../etc/passwd", "..\\..\\windows\\system32\\config\\sam"]
        }
        return {"success": True, "vulnerability_type": vulnerability_type, "payloads": payloads.get(vulnerability_type, [])}

    def encode_decode(self, operation: str, data: str) -> Dict:
        """Encode/decode utilities"""
        import base64
        import urllib.parse
        import html

        result = {"success": True, "operation": operation, "input": data, "output": ""}

        try:
            if operation == "url_encode":
                result["output"] = urllib.parse.quote(data)
            elif operation == "url_decode":
                result["output"] = urllib.parse.unquote(data)
            elif operation == "base64_encode":
                result["output"] = base64.b64encode(data.encode()).decode()
            elif operation == "base64_decode":
                result["output"] = base64.b64decode(data).decode()
            elif operation == "html_encode":
                result["output"] = html.escape(data)
            elif operation == "html_decode":
                result["output"] = html.unescape(data)
            else:
                return {"success": False, "error": f"Unknown operation: {operation}"}

            return result
        except Exception as e:
            return {"success": False, "error": str(e)}



# Initialize ZAP client
zap_client = ZAPClient(ZAP_API_URL, ZAP_API_KEY)


@app.list_tools()
async def list_tools() -> list[Tool]:
    """List available OWASP ZAP tools"""
    return [
        Tool(
            name="check_connection",
            description="""
            Check if OWASP ZAP is running and accessible.
            Verifies API connectivity and returns ZAP version.
            """,
            inputSchema={
                "type": "object",
                "properties": {}
            }
        ),
        # COMMENTED OUT: NOT USEFUL for GraphQL testing
        # Spider and Active Scanner don't understand GraphQL - same issue as Burp Scanner
        # GraphQL requires specialized manual testing, not automated crawling/scanning
        # Tool(
        #     name="spider_scan",
        #     description="[DISABLED] Spider crawler - NOT effective for GraphQL APIs",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "url": {
        #                 "type": "string",
        #                 "description": "Target URL to spider (e.g., https://example.com)"
        #             },
        #             "max_children": {
        #                 "type": "integer",
        #                 "description": "Maximum number of children to crawl per node",
        #                 "default": 10
        #             },
        #             "recurse": {
        #                 "type": "boolean",
        #                 "description": "Whether to recursively crawl discovered links",
        #                 "default": True
        #             },
        #             "scan_path": {
        #                 "type": "boolean",
        #                 "description": "If True, scan the specific path. If False (default), scan entire domain.",
        #                 "default": False
        #             }
        #         },
        #         "required": ["url"]
        #     }
        # ),
        # Tool(
        #     name="get_spider_status",
        #     description="[DISABLED] Not needed - spider not used for GraphQL",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "scan_id": {
        #                 "type": "string",
        #                 "description": "The spider scan ID returned from spider_scan"
        #             }
        #         },
        #         "required": ["scan_id"]
        #     }
        # ),
        # Tool(
        #     name="ajax_spider_scan",
        #     description="[DISABLED] AJAX Spider - NOT effective for GraphQL APIs",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "url": {
        #                 "type": "string",
        #                 "description": "Target URL to scan (e.g., https://example.com)"
        #             },
        #             "max_crawl_depth": {
        #                 "type": "integer",
        #                 "description": "Maximum depth to crawl",
        #                 "default": 5
        #             },
        #             "max_duration": {
        #                 "type": "integer",
        #                 "description": "Maximum duration in minutes",
        #                 "default": 60
        #             }
        #         },
        #         "required": ["url"]
        #     }
        # ),
        # Tool(
        #     name="get_ajax_spider_status",
        #     description="[DISABLED] Not needed - AJAX spider not used for GraphQL",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {}
        #     }
        # ),
        # Tool(
        #     name="active_scan",
        #     description="[DISABLED] Active scanner - NOT effective for GraphQL (like Burp, found 0 issues)",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "url": {
        #                 "type": "string",
        #                 "description": "Target URL to actively scan (e.g., https://example.com)"
        #             },
        #             "recurse": {
        #                 "type": "boolean",
        #                 "description": "Whether to recursively scan discovered URLs",
        #                 "default": True
        #             },
        #             "scan_path": {
        #                 "type": "boolean",
        #                 "description": "If True, scan the specific path. If False (default), scan entire domain.",
        #                 "default": False
        #             }
        #         },
        #         "required": ["url"]
        #     }
        # ),
        # Tool(
        #     name="get_active_scan_status",
        #     description="[DISABLED] Not needed - active scanner not used for GraphQL",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "scan_id": {
        #                 "type": "string",
        #                 "description": "The active scan ID returned from active_scan"
        #             }
        #         },
        #         "required": ["scan_id"]
        #     }
        # ),
        Tool(
            name="get_alerts",
            description="""
            Retrieve security alerts/vulnerabilities detected by ZAP.

            Can filter by:
            - base_url: Only alerts for a specific base URL
            - risk: Filter by risk level (high, medium, low, informational)
            - start/count: Pagination support to handle large result sets
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "base_url": {
                        "type": "string",
                        "description": "Filter alerts by base URL (optional)"
                    },
                    "risk": {
                        "type": "string",
                        "enum": ["high", "medium", "low", "informational", "info"],
                        "description": "Filter by risk level (optional)"
                    },
                    "start": {
                        "type": "integer",
                        "description": "Starting index for pagination (default: 0)",
                        "default": 0
                    },
                    "count": {
                        "type": "integer",
                        "description": "Maximum number of alerts to return (default: 100, max: 1000)",
                        "default": 100
                    }
                }
            }
        ),
        Tool(
            name="get_urls",
            description="""
            Get list of URLs discovered by ZAP spider/scans.
            Useful for understanding what content was found.
            Supports pagination for large result sets.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "base_url": {
                        "type": "string",
                        "description": "Filter URLs by base URL (optional)"
                    },
                    "start": {
                        "type": "integer",
                        "description": "Starting index for pagination (default: 0)",
                        "default": 0
                    },
                    "count": {
                        "type": "integer",
                        "description": "Maximum number of URLs to return (default: 100, max: 1000)",
                        "default": 100
                    }
                }
            }
        ),
        Tool(
            name="send_request",
            description="""
            Send a raw HTTP request through ZAP proxy.
            Useful for manual testing and custom request crafting.

            Format example:
            GET /path HTTP/1.1
            Host: example.com
            User-Agent: Custom-Agent/1.0

            [blank line required before body]
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "request": {
                        "type": "string",
                        "description": "Raw HTTP request to send (including headers and body). Must start with HTTP method (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS) and include Host header."
                    }
                },
                "required": ["request"]
            }
        ),
        # COMMENTED OUT: LOW VALUE - Static configuration, one-time use only
        # Tool(
        #     name="get_proxy_config",
        #     description="[DISABLED] Get ZAP proxy config. Static: 127.0.0.1:8081",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {}
        #     }
        # ),
        Tool(
            name="make_request_and_track",
            description="""
            Make an HTTP request through ZAP proxy and retrieve the captured request/response.
            This tool sends a request through ZAP, waits for it to be captured, then returns
            both the direct response and the captured request/response from ZAP history.
            
            Perfect for tracking login flows, API calls, and web requests with full visibility.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Target URL to request (e.g., https://www.snapdeal.com/login)"
                    },
                    "method": {
                        "type": "string",
                        "enum": ["GET", "POST", "PUT", "DELETE", "PATCH"],
                        "description": "HTTP method",
                        "default": "GET"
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
                    "wait_time": {
                        "type": "number",
                        "description": "Time to wait for ZAP to capture (seconds)",
                        "default": 2.0
                    },
                    "wait_for_render": {
                        "type": "boolean",
                        "description": "Wait for page to fully render with JavaScript (uses headless browser). Only works for GET requests.",
                        "default": False
                    },
                    "render_timeout": {
                        "type": "number",
                        "description": "Maximum time to wait for page rendering (seconds)",
                        "default": 120.0
                    }
                },
                "required": ["url"]
            }
        ),
        # COMMENTED OUT: NOT NEEDED - Scanner stop/remove tools not used
        # Tool(
        #     name="stop_spider_scan",
        #     description="[DISABLED] Not needed - spider not used for GraphQL",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "scan_id": {
        #                 "type": "string",
        #                 "description": "The spider scan ID to stop"
        #             }
        #         },
        #         "required": ["scan_id"]
        #     }
        # ),
        # Tool(
        #     name="remove_spider_scan",
        #     description="[DISABLED] Not needed - spider not used for GraphQL",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "scan_id": {
        #                 "type": "string",
        #                 "description": "The spider scan ID to remove"
        #             }
        #         },
        #         "required": ["scan_id"]
        #     }
        # ),
        # Tool(
        #     name="stop_ajax_spider_scan",
        #     description="[DISABLED] Not needed - AJAX spider not used for GraphQL",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {}
        #     }
        # ),
        # Tool(
        #     name="stop_active_scan",
        #     description="[DISABLED] Not needed - active scanner not used for GraphQL",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "scan_id": {
        #                 "type": "string",
        #                 "description": "The active scan ID to stop"
        #             }
        #         },
        #         "required": ["scan_id"]
        #     }
        # ),
        # Tool(
        #     name="remove_active_scan",
        #     description="[DISABLED] Not needed - active scanner not used for GraphQL",
        #     inputSchema={
        #         "type": "object",
        #         "properties": {
        #             "scan_id": {
        #                 "type": "string",
        #                 "description": "The active scan ID to remove"
        #             }
        #         },
        #         "required": ["scan_id"]
        #     }
        # ),
        Tool(
            name="export_report",
            description="""
            Export a comprehensive security report in various formats.

            Supported formats:
            - html: Full HTML report with styling
            - xml: Structured XML report
            - json: Machine-readable JSON report
            - md: Markdown format for documentation
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "format": {
                        "type": "string",
                        "enum": ["html", "xml", "json", "md"],
                        "description": "Report format",
                        "default": "html"
                    },
                    "report_title": {
                        "type": "string",
                        "description": "Title for the report",
                        "default": "ZAP Security Report"
                    },
                    "report_description": {
                        "type": "string",
                        "description": "Description for the report",
                        "default": ""
                    },
                    "base_url": {
                        "type": "string",
                        "description": "Filter report to specific base URL (optional)"
                    }
                }
            }
        ),
        Tool(
            name="configure_context",
            description="""
            Configure a ZAP context with URL include/exclude patterns.

            Contexts help define scan scope by specifying which URLs to include or exclude.
            Use regex patterns to define the scope.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "context_name": {
                        "type": "string",
                        "description": "Name for the context"
                    },
                    "include_regexes": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of regex patterns to include in context (optional)"
                    },
                    "exclude_regexes": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of regex patterns to exclude from context (optional)"
                    }
                },
                "required": ["context_name"]
            }
        ),
        Tool(
            name="get_contexts",
            description="""
            Get list of all configured ZAP contexts.
            Useful for viewing existing scan scope definitions.
            """,
            inputSchema={
                "type": "object",
                "properties": {}
            }
        ),
        Tool(
            name="call_zap_api",
            description="""
            Generic tool to call ANY ZAP API endpoint directly.
            Provides access to ALL ZAP extensions and capabilities without needing specific tools.

            This powerful tool gives you access to 30+ ZAP components including:
            - OAST (Out-of-Band Application Security Testing)
            - Authentication/Authorization configuration
            - Technology Detection (Wappalyzer)
            - Passive Scanners (pscan)
            - Active Scanners (ascan)
            - Custom Scripts execution
            - Alert Filters
            - GraphQL, OpenAPI, SOAP testing
            - Session Management
            - Network Configuration
            - And many more...

            Common components:
            - oast: Out-of-Band testing
            - authentication: Auth methods
            - authorization: Authorization testing
            - technology: Tech detection (Wappalyzer)
            - pscan: Passive scanners
            - ascan: Active scanners
            - script: Custom scripts
            - alertFilter: Alert filtering
            - openapi, graphql, soap: API testing
            - sessionManagement: Session handling
            - users: User management
            - forcedUser: Forced user mode

            Operation types:
            - view: Read-only operations (query data)
            - action: Write/modify operations (change state)

            Example 1 - Get OAST service:
            {
              "component": "oast",
              "operation_type": "view",
              "operation_name": "getActiveScanOastService"
            }

            Example 2 - List passive scanners:
            {
              "component": "pscan",
              "operation_type": "view",
              "operation_name": "scanners"
            }

            Example 3 - Get authentication methods:
            {
              "component": "authentication",
              "operation_type": "view",
              "operation_name": "getSupportedAuthenticationMethods"
            }
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "component": {
                        "type": "string",
                        "description": "ZAP component name (e.g., 'oast', 'spider', 'ascan', 'pscan', 'authentication', 'technology')"
                    },
                    "operation_type": {
                        "type": "string",
                        "enum": ["view", "action"],
                        "description": "'view' for read-only operations, 'action' for write/modify operations"
                    },
                    "operation_name": {
                        "type": "string",
                        "description": "Specific operation to perform (e.g., 'getActiveScanOastService', 'scanners', 'getSupportedAuthenticationMethods')"
                    },
                    "params": {
                        "type": "object",
                        "description": "Optional parameters for the operation as key-value pairs",
                        "additionalProperties": True
                    }
                },
                "required": ["component", "operation_type", "operation_name"]
            }
        ),
        Tool(
            name="get_history",
            description="""
            Get HTTP request/response history from ZAP proxy.

            Essential for:
            - IDOR testing: Compare what different users see for the same resource
            - SSRF detection: Check if server made internal requests
            - Debugging: Understand complete application flow and traffic

            Returns detailed request/response data including headers and body content.
            Supports pagination for large history sets.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "base_url": {
                        "type": "string",
                        "description": "Filter history by base URL (optional)"
                    },
                    "start": {
                        "type": "integer",
                        "description": "Starting index for pagination (default: 0)",
                        "default": 0
                    },
                    "count": {
                        "type": "integer",
                        "description": "Maximum number of messages to return (default: 100, max: 1000)",
                        "default": 100
                    }
                }
            }
        ),
        Tool(
            name="send_concurrent_requests",
            description="""
            Send multiple identical HTTP requests concurrently (in parallel).

            Essential for:
            - Race condition testing (gift card/coupon redemption, fund transfers)
            - TOCTOU vulnerabilities (Time-of-Check to Time-of-Use)
            - Testing transaction/idempotency controls

            Detects if multiple requests succeed when only one should (e.g., redeeming
            the same gift card 10 times).

            ⚠️ Use with caution - can trigger rate limits or account lockouts.
            """,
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
                        "description": "HTTP method",
                        "default": "GET"
                    },
                    "count": {
                        "type": "integer",
                        "description": "Number of concurrent requests (default: 10, max: 50)",
                        "default": 10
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
                    }
                },
                "required": ["url"]
            }
        ),
        Tool(
            name="store_session",
            description="""
            Store an authentication session for multi-user testing.

            Essential for:
            - IDOR testing: Test if user1 can access user2's resources
            - Broken access control: Verify authorization across different roles
            - Privilege escalation: Compare admin vs regular user capabilities

            Store multiple sessions (e.g., "user1", "user2", "admin") then use them
            with make_request_and_track to test cross-user access.
            """,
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
            name="get_session",
            description="""
            Retrieve a stored authentication session by name.

            Returns session token and user information for use in subsequent requests.
            """,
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
            name="list_sessions",
            description="""
            List all stored authentication sessions.

            Shows session names, user info, and token previews for all stored sessions.
            """,
            inputSchema={
                "type": "object",
                "properties": {}
            }
        ),
        Tool(
            name="compare_responses",
            description="""
            Compare two HTTP responses to detect authorization issues.

            Essential for:
            - IDOR detection: Compare user1's access vs user2's access to same resource
            - Authorization testing: Verify if unauthorized access returns different data
            - Business logic: Check if manipulated data is validated server-side

            Provides detailed comparison including status codes, content similarity,
            and automatic security assessment with recommendations.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "response1": {
                        "type": "object",
                        "description": "First response (from make_request_and_track or get_history)"
                    },
                    "response2": {
                        "type": "object",
                        "description": "Second response to compare"
                    },
                    "comparison_name": {
                        "type": "string",
                        "description": "Optional name for this comparison (e.g., 'user1_vs_user2')",
                        "default": ""
                    }
                },
                "required": ["response1", "response2"]
            }
        ),
        Tool(
            name="jwt_analyze",
            description="""
            Decode, validate, and analyze JWT tokens for security vulnerabilities.

            Essential for:
            - JWT structure analysis (header, payload, signature)
            - Algorithm confusion attacks (alg: none, RS256 to HS256)
            - Token expiration analysis
            - Signature verification testing
            - Sensitive data in payload detection

            Returns decoded token, security issues, and attack vectors.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "token": {
                        "type": "string",
                        "description": "JWT token to analyze"
                    },
                    "test_attacks": {
                        "type": "boolean",
                        "description": "Generate attack variations (alg:none, weak signatures)",
                        "default": True
                    }
                },
                "required": ["token"]
            }
        ),
        Tool(
            name="analyze_cookies",
            description="""
            Analyze cookie security attributes and identify vulnerabilities.

            Checks for:
            - Missing HttpOnly flag (XSS cookie theft)
            - Missing Secure flag (transmission over HTTP)
            - Missing/weak SameSite attribute (CSRF)
            - Cookie scope issues (Domain, Path)
            - Sensitive data in cookies
            - Weak session tokens

            Returns detailed security assessment for each cookie.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL to analyze cookies from"
                    },
                    "cookies": {
                        "type": "object",
                        "description": "Optional: Provide cookies directly as dict"
                    }
                },
                "required": []
            }
        ),
        Tool(
            name="test_security_headers",
            description="""
            Analyze HTTP security headers and identify missing protections.

            Checks for:
            - Content-Security-Policy (XSS protection)
            - X-Frame-Options (Clickjacking protection)
            - X-Content-Type-Options (MIME sniffing)
            - Strict-Transport-Security (HTTPS enforcement)
            - X-XSS-Protection (Legacy XSS filter)
            - Referrer-Policy (Information leakage)
            - Permissions-Policy (Feature restrictions)

            Returns: Severity ratings and recommendations for each missing/weak header.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL to test security headers"
                    }
                },
                "required": ["url"]
            }
        ),
        Tool(
            name="fingerprint_technology",
            description="""
            Detect technology stack, frameworks, and versions used by the application.

            Uses Wappalyzer-style detection to identify:
            - Web servers (Apache, Nginx, IIS)
            - Programming languages (PHP, Python, Node.js, Java)
            - Frameworks (React, Vue, Angular, Django, Laravel)
            - CMS (WordPress, Drupal, Joomla)
            - JavaScript libraries (jQuery, Bootstrap)
            - Analytics (Google Analytics, Mixpanel)
            - CDNs and hosting providers

            Returns: Technology list with versions (if detectable) and confidence levels.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Target URL to fingerprint"
                    }
                },
                "required": ["url"]
            }
        ),
        Tool(
            name="test_csp",
            description="""
            Analyze Content Security Policy for bypasses and weaknesses.

            Tests for:
            - Missing CSP header
            - Unsafe directives (unsafe-inline, unsafe-eval)
            - Wildcard sources (*)
            - data: URI allowed
            - CDN bypasses
            - CSP version and compatibility
            - XSS attack surface via CSP weaknesses

            Returns: Detailed CSP analysis with bypass techniques and recommendations.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL to analyze CSP"
                    },
                    "csp_header": {
                        "type": "string",
                        "description": "Optional: Provide CSP header directly"
                    }
                },
                "required": []
            }
        ),
        Tool(
            name="test_cors",
            description="""
            Test for CORS (Cross-Origin Resource Sharing) misconfigurations.

            Tests for:
            - Access-Control-Allow-Origin: * (overly permissive)
            - Reflected Origin (dynamic CORS bypass)
            - Null origin allowed
            - Credentials allowed with wildcard
            - Pre-flight bypass
            - Subdomain takeover via CORS

            Returns: CORS vulnerabilities with exploitation proof-of-concept.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Target URL/API to test CORS"
                    },
                    "test_origins": {
                        "type": "array",
                        "description": "Origins to test (default: evil.com, attacker.com, null)",
                        "items": {"type": "string"}
                    }
                },
                "required": ["url"]
            }
        ),
        Tool(
            name="generate_payloads",
            description="""
            Generate vulnerability-specific payloads for manual testing.

            Generates payloads for:
            - SQL Injection (MySQL, PostgreSQL, MSSQL, Oracle)
            - XSS (Reflected, Stored, DOM-based, Filter bypasses)
            - XXE (XML External Entity)
            - SSRF (localhost, cloud metadata, protocol smuggling)
            - Command Injection (Linux, Windows)
            - LDAP Injection
            - NoSQL Injection (MongoDB)
            - SSTI (Jinja2, ERB, FreeMarker)

            Returns: Categorized payload list with descriptions.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "vulnerability_type": {
                        "type": "string",
                        "description": "Vulnerability type",
                        "enum": ["sqli", "xss", "xxe", "ssrf", "command_injection", "ldap", "nosql", "ssti", "all"]
                    },
                    "database_type": {
                        "type": "string",
                        "description": "For SQLi: database type (mysql, postgresql, mssql, oracle)",
                        "default": "mysql"
                    },
                    "encoding": {
                        "type": "string",
                        "description": "Payload encoding (none, url, base64, unicode)",
                        "default": "none"
                    }
                },
                "required": ["vulnerability_type"]
            }
        ),
        Tool(
            name="encode_decode",
            description="""
            Encode/decode utilities for payload manipulation and analysis.

            Supports:
            - URL encoding/decoding
            - Base64 encoding/decoding
            - HTML entity encoding/decoding
            - Unicode encoding/decoding
            - Hex encoding/decoding
            - JWT decode
            - Hash identification (MD5, SHA1, SHA256, bcrypt)

            Returns: Encoded/decoded output and detected encoding types.
            """,
            inputSchema={
                "type": "object",
                "properties": {
                    "operation": {
                        "type": "string",
                        "description": "Operation to perform",
                        "enum": ["url_encode", "url_decode", "base64_encode", "base64_decode",
                                "html_encode", "html_decode", "unicode_encode", "unicode_decode",
                                "hex_encode", "hex_decode", "identify_hash"]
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


@app.call_tool()
async def call_tool(name: str, arguments: Any) -> Sequence[TextContent]:
    """Handle tool calls from Cursor"""
    try:
        logger.info(f"🔧 Tool called: {name}")
        logger.info(f"   Arguments: {json.dumps(arguments, indent=2)}")
        
        if name == "check_connection":
            result = zap_client.check_connection()
            if result["success"]:
                version = result["data"] if isinstance(result["data"], str) else "unknown"
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": True,
                        "connected": True,
                        "message": "✅ Connected to OWASP ZAP",
                        "version": version,
                        "api_url": ZAP_API_URL
                    }, indent=2)
                )]
            else:
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": False,
                        "connected": False,
                        "error": result["error"],
                        "api_url": ZAP_API_URL,
                        "hint": "Make sure OWASP ZAP is running with REST API enabled (Tools → Options → API)"
                    }, indent=2)
                )]
        
        # DISABLED: spider_scan
        # elif name == "spider_scan":
            url = arguments.get("url")
            max_children = arguments.get("max_children", 10)
            recurse = arguments.get("recurse", True)
            scan_path = arguments.get("scan_path", False)

            result = zap_client.spider_scan(url, max_children, recurse, scan_path)
            
            if result["success"]:
                scan_id = result["data"] if isinstance(result["data"], str) else "unknown"
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": True,
                        "message": f"Started spider scan on {url}",
                        "scan_id": scan_id,
                        "scan_type": "spider"
                    }, indent=2)
                )]
            else:
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": False,
                        "error": result["error"]
                    }, indent=2)
                )]
        
        # DISABLED: get_spider_status
        # elif name == "get_spider_status":
            scan_id = arguments.get("scan_id")
            result = zap_client.get_spider_status(scan_id)
            
            if result["success"]:
                status = result["data"]
                # Handle different response formats from ZAP API
                if isinstance(status, dict):
                    # If it's a dict, try to extract the status value
                    progress = status.get("status", status.get("percentage", 0))
                elif isinstance(status, str) and status.isdigit():
                    progress = int(status)
                elif isinstance(status, (int, float)):
                    progress = int(status)
                else:
                    progress = 0
                
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": True,
                        "scan_id": scan_id,
                        "progress": progress,
                        "status": "running" if isinstance(progress, (int, float)) and progress < 100 else "completed"
                    }, indent=2)
                )]
            else:
                return [TextContent(
                    type="text",
                    text=json.dumps(result, indent=2)
                )]
        
        # DISABLED: ajax_spider_scan
        # elif name == "ajax_spider_scan":
            url = arguments.get("url")
            max_crawl_depth = arguments.get("max_crawl_depth", 5)
            max_duration = arguments.get("max_duration", 60)
            
            result = zap_client.ajax_spider_scan(url, max_crawl_depth, max_duration)
            
            if result["success"]:
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": True,
                        "message": f"Started AJAX Spider scan on {url}",
                        "scan_type": "ajax_spider",
                        "max_crawl_depth": max_crawl_depth,
                        "max_duration": max_duration,
                        "note": "AJAX Spider uses a headless browser to crawl JavaScript applications"
                    }, indent=2)
                )]
            else:
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": False,
                        "error": result.get("error", "Unknown error")
                    }, indent=2)
                )]
        
        # DISABLED: get_ajax_spider_status
        # elif name == "get_ajax_spider_status":
            result = zap_client.get_ajax_spider_status()
            
            return [TextContent(
                type="text",
                text=json.dumps({
                    "success": result["success"],
                    "status": result.get("status", "unknown"),
                    "results_count": result.get("results_count", 0),
                    "message": "running" if result.get("status") == "running" else "stopped"
                }, indent=2)
            )]
        
        # DISABLED: active_scan
        # elif name == "active_scan":
            url = arguments.get("url")
            recurse = arguments.get("recurse", True)
            scan_path = arguments.get("scan_path", False)

            result = zap_client.active_scan(url, recurse, scan_path)
            
            if result["success"]:
                scan_id = result["data"] if isinstance(result["data"], str) else "unknown"
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": True,
                        "message": f"Started active scan on {url}",
                        "scan_id": scan_id,
                        "scan_type": "active",
                        "warning": "Active scanning can be intrusive - use with caution"
                    }, indent=2)
                )]
            else:
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": False,
                        "error": result["error"]
                    }, indent=2)
                )]
        
        # DISABLED: get_active_scan_status
        # elif name == "get_active_scan_status":
            scan_id = arguments.get("scan_id")
            result = zap_client.get_active_scan_status(scan_id)
            
            if result["success"]:
                status = result["data"]
                # Handle different response formats from ZAP API
                if isinstance(status, dict):
                    # If it's a dict, try to extract the status value
                    progress = status.get("status", status.get("percentage", 0))
                elif isinstance(status, str) and status.isdigit():
                    progress = int(status)
                elif isinstance(status, (int, float)):
                    progress = int(status)
                else:
                    progress = 0
                
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": True,
                        "scan_id": scan_id,
                        "progress": progress,
                        "status": "running" if isinstance(progress, (int, float)) and progress < 100 else "completed"
                    }, indent=2)
                )]
            else:
                return [TextContent(
                    type="text",
                    text=json.dumps(result, indent=2)
                )]
        
        elif name == "get_alerts":
            base_url = arguments.get("base_url")
            risk = arguments.get("risk")
            start = arguments.get("start", 0)
            count = arguments.get("count", 100)

            result = zap_client.get_alerts(base_url, risk, start, count)

            if result["success"]:
                alerts = result.get("data", [])
                alert_count = result.get("count", len(alerts) if isinstance(alerts, list) else 0)
                has_more = result.get("has_more", False)
                pagination_note = result.get("pagination_note", "")

                # Group alerts by risk level
                risk_summary = {}
                if isinstance(alerts, list):
                    for alert in alerts:
                        risk_level = alert.get("risk", "Unknown")
                        risk_summary[risk_level] = risk_summary.get(risk_level, 0) + 1

                response = {
                    "success": True,
                    "count": alert_count,
                    "start": start,
                    "has_more": has_more,
                    "pagination_note": pagination_note,
                    "risk_summary": risk_summary,
                    "alerts": alerts
                }

                if has_more:
                    response["next_page_hint"] = f"Use start={start + alert_count} to get next page"

                return [TextContent(
                    type="text",
                    text=json.dumps(response, indent=2)
                )]
            else:
                return [TextContent(
                    type="text",
                    text=json.dumps(result, indent=2)
                )]
        
        elif name == "get_urls":
            base_url = arguments.get("base_url")
            start = arguments.get("start", 0)
            count = arguments.get("count", 100)

            result = zap_client.get_urls(base_url, start, count)

            if result["success"]:
                urls = result.get("data", [])
                url_count = result.get("count", len(urls) if isinstance(urls, list) else 0)
                has_more = result.get("has_more", False)
                pagination_note = result.get("pagination_note", "")

                response = {
                    "success": True,
                    "count": url_count,
                    "start": start,
                    "has_more": has_more,
                    "pagination_note": pagination_note,
                    "urls": urls
                }

                if has_more:
                    response["next_page_hint"] = f"Use start={start + url_count} to get next page"

                return [TextContent(
                    type="text",
                    text=json.dumps(response, indent=2)
                )]
            else:
                return [TextContent(
                    type="text",
                    text=json.dumps(result, indent=2)
                )]
        
        elif name == "send_request":
            request = arguments.get("request")
            result = zap_client.send_request(request)
            
            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]
        
        # DISABLED: get_proxy_config
        # elif name == "get_proxy_config":
            result = zap_client.get_proxy_config()
            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]
        
        # DISABLED: stop_spider_scan
        # elif name == "stop_spider_scan":
            scan_id = arguments.get("scan_id")
            result = zap_client.stop_spider_scan(scan_id)
            return [TextContent(type="text", text=json.dumps(result, indent=2))]

        # DISABLED: remove_spider_scan
        # elif name == "remove_spider_scan":
            scan_id = arguments.get("scan_id")
            result = zap_client.remove_spider_scan(scan_id)
            return [TextContent(type="text", text=json.dumps(result, indent=2))]

        # DISABLED: stop_ajax_spider_scan
        # elif name == "stop_ajax_spider_scan":
            result = zap_client.stop_ajax_spider_scan()
            return [TextContent(type="text", text=json.dumps(result, indent=2))]

        # DISABLED: stop_active_scan
        # elif name == "stop_active_scan":
            scan_id = arguments.get("scan_id")
            result = zap_client.stop_active_scan(scan_id)
            return [TextContent(type="text", text=json.dumps(result, indent=2))]

        # DISABLED: remove_active_scan
        # elif name == "remove_active_scan":
            scan_id = arguments.get("scan_id")
            result = zap_client.remove_active_scan(scan_id)
            return [TextContent(type="text", text=json.dumps(result, indent=2))]

        elif name == "export_report":
            format_type = arguments.get("format", "html")
            report_title = arguments.get("report_title", "ZAP Security Report")
            report_description = arguments.get("report_description", "")
            base_url = arguments.get("base_url")

            result = zap_client.export_report(format_type, report_title, report_description, base_url)

            if result["success"]:
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": True,
                        "format": result.get("format"),
                        "report_file": result.get("report_file"),
                        "message": result.get("message")
                    }, indent=2)
                )]
            else:
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

        elif name == "configure_context":
            context_name = arguments.get("context_name")
            include_regexes = arguments.get("include_regexes")
            exclude_regexes = arguments.get("exclude_regexes")

            result = zap_client.configure_context(context_name, include_regexes, exclude_regexes)
            return [TextContent(type="text", text=json.dumps(result, indent=2))]

        elif name == "get_contexts":
            result = zap_client.get_contexts()

            if result["success"]:
                contexts = result.get("contexts", [])
                count = result.get("count", 0)
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": True,
                        "count": count,
                        "contexts": contexts
                    }, indent=2)
                )]
            else:
                return [TextContent(type="text", text=json.dumps(result, indent=2))]

        elif name == "make_request_and_track":
            url = arguments.get("url")
            method = arguments.get("method", "GET")
            headers = arguments.get("headers")
            data = arguments.get("data")
            json_data = arguments.get("json")
            params = arguments.get("params")
            wait_time = arguments.get("wait_time", 2.0)
            wait_for_render = arguments.get("wait_for_render", False)
            # Handle string booleans from MCP
            if isinstance(wait_for_render, str):
                wait_for_render = wait_for_render.lower() in ("true", "1", "yes")
            render_timeout = arguments.get("render_timeout", 120.0)
            if isinstance(render_timeout, str):
                render_timeout = float(render_timeout)
            
            result = zap_client.make_request_and_track(
                url=url,
                method=method,
                headers=headers,
                data=data,
                json_data=json_data,
                params=params,
                wait_time=wait_time,
                wait_for_render=wait_for_render,
                render_timeout=render_timeout,
                mcp_tool_name=name,  # Pass MCP tool name
                mcp_arguments=arguments  # Pass all MCP arguments
            )
            
            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        # elif name == "call_zap_api":
            component = arguments.get("component")
            operation_type = arguments.get("operation_type")
            operation_name = arguments.get("operation_name")
            params = arguments.get("params", {})

            # Build endpoint URL: /component/operation_type/operation_name/
            endpoint = f"/{component}/{operation_type}/{operation_name}/"

            # Use the existing _make_request method from ZAPClient
            result = zap_client._make_request(endpoint, params=params)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "get_history":
            base_url = arguments.get("base_url")
            start = arguments.get("start", 0)
            count = arguments.get("count", 100)

            result = zap_client.get_history(base_url, start, count)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "send_concurrent_requests":
            url = arguments.get("url")
            method = arguments.get("method", "GET")
            count = arguments.get("count", 10)
            headers = arguments.get("headers")
            data = arguments.get("data")
            json_data = arguments.get("json")
            params = arguments.get("params")

            result = zap_client.send_concurrent_requests(
                url, method, count, headers, data, json_data, params
            )

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "store_session":
            session_name = arguments.get("session_name")
            token = arguments.get("token")
            user_info = arguments.get("user_info")

            result = zap_client.store_session(session_name, token, user_info)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "get_session":
            session_name = arguments.get("session_name")

            result = zap_client.get_session(session_name)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "list_sessions":
            result = zap_client.list_sessions()

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "compare_responses":
            response1 = arguments.get("response1")
            response2 = arguments.get("response2")
            comparison_name = arguments.get("comparison_name", "")

            result = zap_client.compare_responses(response1, response2, comparison_name)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "jwt_analyze":
            token = arguments.get("token")
            test_attacks = arguments.get("test_attacks", True)

            result = zap_client.jwt_analyze(token, test_attacks)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "analyze_cookies":
            url = arguments.get("url")
            cookies = arguments.get("cookies")

            result = zap_client.analyze_cookies(url, cookies)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "test_security_headers":
            url = arguments.get("url")

            result = zap_client.test_security_headers(url)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "fingerprint_technology":
            url = arguments.get("url")

            result = zap_client.fingerprint_technology(url)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "test_csp":
            url = arguments.get("url")
            csp_header = arguments.get("csp_header")

            result = zap_client.test_csp(url, csp_header)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "test_cors":
            url = arguments.get("url")
            test_origins = arguments.get("test_origins", ["https://evil.com", "https://attacker.com", "null"])

            result = zap_client.test_cors(url, test_origins)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "generate_payloads":
            vulnerability_type = arguments.get("vulnerability_type")
            database_type = arguments.get("database_type", "mysql")
            encoding = arguments.get("encoding", "none")

            result = zap_client.generate_payloads(vulnerability_type, database_type, encoding)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        elif name == "encode_decode":
            operation = arguments.get("operation")
            data = arguments.get("data")

            result = zap_client.encode_decode(operation, data)

            return [TextContent(
                type="text",
                text=json.dumps(result, indent=2)
            )]

        else:
            return [TextContent(
                type="text",
                text=json.dumps({
                    "success": False,
                    "error": f"Unknown tool: {name}"
                })
            )]
    
    except Exception as e:
        logger.error(f"❌ Tool execution error: {e}")
        import traceback
        logger.error(traceback.format_exc())
        
        return [TextContent(
            type="text",
            text=json.dumps({
                "success": False,
                "error": str(e),
                "traceback": traceback.format_exc()
            })
        )]


async def main():
    """Run the MCP server"""
    logger.info("=" * 80)
    logger.info("🛡️  Starting OWASP ZAP MCP Server")
    logger.info(f"   API URL: {ZAP_API_URL}")
    logger.info("=" * 80)
    
    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options()
        )


if __name__ == "__main__":
    asyncio.run(main())