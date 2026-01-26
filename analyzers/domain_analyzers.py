import asyncio
from typing import Dict, Any
from .base import BaseAnalyzer

class DomainAnalyzer(BaseAnalyzer):
    """Analyzer for domains across multiple platforms"""
    
    async def analyze_all(self, domain: str) -> Dict[str, Any]:
        """Run all domain analysis platforms concurrently (only those with configured API keys)"""
        from config import config
        
        # Build task list based on configured API keys
        task_mapping = []
        
        if config.VIRUSTOTAL_API_KEY:
            task_mapping.append(("virustotal", self.virustotal(domain)))
        if config.MXTOOLBOX_API_KEY:
            task_mapping.append(("mxtoolbox", self.mxtoolbox(domain)))
        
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
    
    async def virustotal(self, domain: str) -> Dict[str, Any]:
        """Check domain on VirusTotal"""
        from config import config
        if not config.VIRUSTOTAL_API_KEY:
            return self._format_error_response("API key not configured")
        
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": config.VIRUSTOTAL_API_KEY}
        
        response = await self._make_request(url, headers=headers)
        
        if "error" in response:
            return self._format_error_response(response["error"])
        
        data = response.get("data", {})
        attributes = data.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values())
        
        threat_level = "malicious" if malicious > 0 else ("suspicious" if suspicious > 0 else "clean")
        
        whois = attributes.get("whois", "")
        creation_date = "Unknown"
        if "Creation Date:" in whois:
            creation_date = whois.split("Creation Date:")[1].split("\n")[0].strip()
        
        return self._format_success_response({
            "detections": f"{malicious + suspicious}/{total}",
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "creation_date": creation_date,
            "registrar": attributes.get("registrar", "Unknown"),
            "categories": ", ".join(attributes.get("categories", {}).values()) if attributes.get("categories") else "None",
            "reputation": attributes.get("reputation", 0),
            "popularity_rank": attributes.get("popularity_ranks", {}).get("Alexa", {}).get("rank", "N/A"),
            "last_analysis_date": attributes.get("last_analysis_date", "N/A"),
            "report_link": f"https://www.virustotal.com/gui/domain/{domain}"
        }, threat_level)
    
    async def mxtoolbox(self, domain: str) -> Dict[str, Any]:
        """Check domain on MXToolbox"""
        from config import config
        if not config.MXTOOLBOX_API_KEY:
            return self._format_success_response({
                "dns_health": "Manual check required",
                "mx_records": "N/A",
                "blacklist_status": "N/A",
                "spf_record": "N/A",
                "dkim_record": "N/A",
                "dmarc_record": "N/A",
                "report_link": f"https://mxtoolbox.com/SuperTool.aspx?action=mx:{domain}",
                "note": "MXToolbox API key not configured"
            }, "unknown")
        
        # MXToolbox API endpoint for MX lookup
        url = f"https://api.mxtoolbox.com/api/v1/Lookup/mx/{domain}"
        headers = {
            "Authorization": config.MXTOOLBOX_API_KEY,
            "Content-Type": "application/json"
        }
        
        response = await self._make_request(url, headers=headers)
        
        if "error" in response:
            return self._format_error_response(response["error"])
        
        # MXToolbox can return a list or dict - handle both
        if isinstance(response, list):
            if len(response) == 0:
                return self._format_error_response("No data returned from MXToolbox")
            response = response[0]  # Take first result
        
        # Parse MX records
        failed = response.get("Failed", [])
        passed = response.get("Passed", [])
        mx_records = response.get("Information", [])
        
        issues_count = len(failed) if isinstance(failed, list) else 0
        threat_level = "suspicious" if issues_count > 3 else ("clean" if issues_count == 0 else "unknown")
        
        return self._format_success_response({
            "dns_health": f"{len(passed) if isinstance(passed, list) else 0} checks passed, {issues_count} issues",
            "mx_records": ", ".join([rec.get("MailServer", "Unknown") for rec in mx_records[:3]]) if isinstance(mx_records, list) and mx_records else "None",
            "issues": ", ".join([item.get("Name", "Unknown") for item in failed[:3]]) if isinstance(failed, list) and failed else "None",
            "status": response.get("Status", "N/A"),
            "report_link": f"https://mxtoolbox.com/SuperTool.aspx?action=mx:{domain}"
        }, threat_level)
    
    async def cisco_talos(self, domain: str) -> Dict[str, Any]:
        """Check domain on Cisco Talos (placeholder)"""
        # Cisco Talos doesn't have a public API
        return self._format_success_response({
            "reputation": "Manual check required",
            "category": "N/A",
            "web_reputation": "N/A",
            "email_reputation": "N/A",
            "report_link": f"https://talosintelligence.com/reputation_center/lookup?search={domain}",
            "note": "Cisco Talos requires manual verification"
        }, "unknown")
    
    async def urlvoid(self, domain: str) -> Dict[str, Any]:
        """Check domain on URLVoid (placeholder)"""
        # URLVoid doesn't have a free public API
        return self._format_success_response({
            "blacklist_engines": "Manual check required",
            "detection_rate": "N/A",
            "domain_age": "N/A",
            "server_location": "N/A",
            "report_link": f"https://www.urlvoid.com/scan/{domain}/",
            "note": "URLVoid requires manual verification or paid API"
        }, "unknown")
