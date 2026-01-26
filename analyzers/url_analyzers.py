import asyncio
from typing import Dict, Any
from .base import BaseAnalyzer
from datetime import datetime

class URLAnalyzer(BaseAnalyzer):
    """Analyzer for URLs across multiple platforms"""
    
    async def analyze_all(self, url: str) -> Dict[str, Any]:
        """Run all URL analysis platforms concurrently (only those with configured API keys)"""
        from config import config
        
        # Build task list based on configured API keys
        task_mapping = []
        
        if config.VIRUSTOTAL_API_KEY:
            task_mapping.append(("virustotal", self.virustotal(url)))
        if config.URLSCAN_API_KEY:
            task_mapping.append(("urlscan_io", self.urlscan_io(url)))
        
        # Run tasks concurrently
        tasks = [task for _, task in task_mapping]
        results_list = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Map results back to platform names
        results = {}
        for i, (platform, _) in enumerate(task_mapping):
            if isinstance(results_list[i], Exception):
                results[platform] = self._format_error_response(str(results_list[i]))
            else:
                results[platform] = results_list[i]
        
        return results
    
    async def virustotal(self, url: str) -> Dict[str, Any]:
        """Check URL on VirusTotal"""
        from config import config
        if not config.VIRUSTOTAL_API_KEY:
            return self._format_error_response("API key not configured")
        
        # First, submit URL for analysis
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": config.VIRUSTOTAL_API_KEY}
        
        response = await self._make_request(api_url, headers=headers)
        
        if "error" in response:
            return self._format_error_response(response["error"])
        
        data = response.get("data", {})
        attributes = data.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values())
        
        threat_level = "malicious" if malicious > 0 else ("suspicious" if suspicious > 0 else "clean")
        
        categories = attributes.get("categories", {})
        
        return self._format_success_response({
            "detections": f"{malicious + suspicious}/{total}",
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "threat_categories": ", ".join(categories.values()) if categories else "None",
            "last_analysis_date": attributes.get("last_analysis_date", "N/A"),
            "final_url": attributes.get("last_final_url", url),
            "title": attributes.get("title", "N/A"),
            "reputation": attributes.get("reputation", 0),
            "report_link": f"https://www.virustotal.com/gui/url/{url_id}"
        }, threat_level)
    
    async def urlvoid(self, url: str) -> Dict[str, Any]:
        """Check URL on URLVoid (placeholder)"""
        # URLVoid doesn't have a free public API
        return self._format_success_response({
            "blacklist_status": "Manual check required",
            "risk_score": "N/A",
            "detection_engines": "N/A",
            "ip_address": "N/A",
            "report_link": f"https://www.urlvoid.com/scan/{url}/",
            "note": "URLVoid requires manual verification or paid API"
        }, "unknown")
    
    async def browserling(self, url: str) -> Dict[str, Any]:
        """Check URL on Browserling Sandbox (placeholder)"""
        # Browserling has an API but requires authentication
        return self._format_success_response({
            "screenshot": "Manual check required",
            "http_response": "N/A",
            "redirects": "N/A",
            "security_warnings": "N/A",
            "report_link": f"https://www.browserling.com/browse/win/7/chrome/latest/{url}",
            "note": "Browserling requires account for live sandbox testing"
        }, "unknown")
    
    async def urlscan_io(self, url: str) -> Dict[str, Any]:
        """Check URL on URLScan.io"""
        from config import config
        if not config.URLSCAN_API_KEY:
            return self._format_error_response("API key not configured")
        
        # Submit URL for scanning
        submit_url = "https://urlscan.io/api/v1/scan/"
        headers = {
            "API-Key": config.URLSCAN_API_KEY,
            "Content-Type": "application/json"
        }
        data = {"url": url, "visibility": "public"}
        
        response = await self._make_request(submit_url, headers=headers, method="POST", data=data)
        
        if "error" in response:
            return self._format_error_response(response["error"])
        
        # Get scan UUID
        scan_uuid = response.get("uuid")
        if not scan_uuid:
            return self._format_error_response("Failed to get scan UUID")
        
        # Poll for results with retries (URLScan typically takes 10-30 seconds)
        result_url = f"https://urlscan.io/api/v1/result/{scan_uuid}/"
        max_retries = 6  # Total wait time: up to 30 seconds
        retry_delay = 5  # Wait 5 seconds between retries
        
        result = None
        for attempt in range(max_retries):
            await asyncio.sleep(retry_delay)
            result = await self._make_request(result_url)
            
            # If successful, break the loop
            if "error" not in result and result.get("verdicts"):
                break
        
        # If still not ready after all retries, return in-progress status with N/A
        if not result or "error" in result or not result.get("verdicts"):
            return {
                "status": "N/A",
                "data": {
                    "scan_status": "In Progress",
                    "scan_id": scan_uuid,
                    "note": "URLScan analysis takes 10-30 seconds. Visit the report link to check status.",
                    "report_link": f"https://urlscan.io/result/{scan_uuid}/"
                },
                "threat_level": "unknown",
                "timestamp": datetime.now().isoformat()
            }
        
        verdicts = result.get("verdicts", {})
        overall = verdicts.get("overall", {})
        
        malicious = overall.get("malicious", False)
        score = overall.get("score", 0)
        
        threat_level = "malicious" if malicious else ("suspicious" if score > 30 else "clean")
        
        page = result.get("page", {})
        lists = result.get("lists", {})
        
        return self._format_success_response({
            "verdict": "Malicious" if malicious else "Safe",
            "score": f"{score}/100",
            "screenshot": page.get("screenshot", "N/A"),
            "domains_contacted": len(lists.get("domains", [])),
            "ips_contacted": len(lists.get("ips", [])),
            "links_found": len(lists.get("linkDomains", [])),
            "cookies_set": len(lists.get("cookies", [])),
            "country": page.get("country", "Unknown"),
            "server": page.get("server", "Unknown"),
            "report_link": f"https://urlscan.io/result/{scan_uuid}/"
        }, threat_level)
