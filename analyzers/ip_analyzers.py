import asyncio
from typing import Dict, Any
from .base import BaseAnalyzer
from config import config

class IPAnalyzer(BaseAnalyzer):
    """Analyzer for IP addresses across multiple platforms"""
    
    async def analyze_all(self, ip: str) -> Dict[str, Any]:
        """Run all IP analysis platforms concurrently (only those with configured API keys)"""
        from config import config
        
        # Build task list based on configured API keys
        task_mapping = []
        
        if config.VIRUSTOTAL_API_KEY:
            task_mapping.append(("virustotal", self.virustotal(ip)))
        if config.ABUSEIPDB_API_KEY:
            task_mapping.append(("abuseipdb", self.abuseipdb(ip)))
        # IBM XForce disabled - credentials are invalid
        # if config.IBM_XFORCE_API_KEY:
        #     task_mapping.append(("ibm_xforce", self.ibm_xforce(ip)))
        if config.MXTOOLBOX_API_KEY:
            task_mapping.append(("mxtoolbox", self.mxtoolbox(ip)))
        if config.ALIENVAULT_API_KEY:
            task_mapping.append(("alienvault_otx", self.alienvault_otx(ip)))
        if config.SHODAN_API_KEY:
            task_mapping.append(("shodan", self.shodan(ip)))
        if config.PROXYCHECK_API_KEY:
            task_mapping.append(("proxycheck", self.proxycheck(ip)))
        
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
    
    async def virustotal(self, ip: str) -> Dict[str, Any]:
        """Check IP on VirusTotal"""
        if not config.VIRUSTOTAL_API_KEY:
            return self._format_error_response("API key not configured")
        
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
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
        
        return self._format_success_response({
            "detections": f"{malicious + suspicious}/{total}",
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "country": attributes.get("country", "Unknown"),
            "asn": attributes.get("asn", "Unknown"),
            "owner": attributes.get("as_owner", "Unknown"),
            "last_analysis_date": attributes.get("last_analysis_date", "N/A"),
            "reputation": attributes.get("reputation", 0),
            "report_link": f"https://www.virustotal.com/gui/ip-address/{ip}"
        }, threat_level)
    
    async def virustotal_reanalyze(self, ip: str) -> Dict[str, Any]:
        """Request VirusTotal to re-analyze an IP address"""
        if not config.VIRUSTOTAL_API_KEY:
            return self._format_error_response("API key not configured")
        
        # First, trigger re-analysis
        analyse_url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}/analyse"
        headers = {"x-apikey": config.VIRUSTOTAL_API_KEY}
        
        analyse_response = await self._make_request(analyse_url, headers=headers, method="POST")
        
        if "error" in analyse_response:
            return self._format_error_response(f"Re-analysis failed: {analyse_response['error']}")
        
        # Wait a moment for analysis to start
        await asyncio.sleep(2)
        
        # Now fetch the updated report
        return await self.virustotal(ip)
    
    async def abuseipdb(self, ip: str) -> Dict[str, Any]:
        """Check IP on AbuseIPDB"""
        if not config.ABUSEIPDB_API_KEY:
            return self._format_error_response("API key not configured")
        
        url = f"https://api.abuseipdb.com/api/v2/check"
        headers = {
            "Key": config.ABUSEIPDB_API_KEY,
            "Accept": "application/json"
        }
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        
        url_with_params = f"{url}?ipAddress={ip}&maxAgeInDays=90"
        response = await self._make_request(url_with_params, headers=headers)
        
        if "error" in response:
            return self._format_error_response(response["error"])
        
        data = response.get("data", {})
        score = data.get("abuseConfidenceScore", 0)
        total_reports = data.get("totalReports", 0)
        
        # More accurate threat classification based on score
        if score == 0 and total_reports == 0:
            threat_level = "clean"
        elif score > 75 or total_reports > 10:
            threat_level = "malicious"
        elif score > 10 or total_reports > 0:
            threat_level = "suspicious"
        else:
            threat_level = "clean"
        
        return self._format_success_response({
            "abuse_score": f"{score}%",
            "total_reports": data.get("totalReports", 0),
            "num_distinct_users": data.get("numDistinctUsers", 0),
            "last_reported": data.get("lastReportedAt", "Never"),
            "country_code": data.get("countryCode", "Unknown"),
            "usage_type": data.get("usageType", "Unknown"),
            "isp": data.get("isp", "Unknown"),
            "domain": data.get("domain", "N/A"),
            "is_whitelisted": data.get("isWhitelisted", False)
        }, threat_level)
    
    async def ibm_xforce(self, ip: str) -> Dict[str, Any]:
        """Check IP on IBM XForce"""
        if not config.IBM_XFORCE_API_KEY:
            return self._format_error_response("API key not configured")
        
        # IBM XForce uses Basic Auth
        import base64
        credentials = f"{config.IBM_XFORCE_API_KEY}:{config.IBM_XFORCE_PASSWORD}"
        encoded = base64.b64encode(credentials.encode()).decode()
        
        url = f"https://api.xforce.ibmcloud.com/ipr/{ip}"
        headers = {"Authorization": f"Basic {encoded}"}
        
        response = await self._make_request(url, headers=headers)
        
        if "error" in response:
            return self._format_error_response(response["error"])
        
        score = response.get("score", 0)
        cats = response.get("cats", {})
        
        threat_level = "malicious" if score >= 7 else ("suspicious" if score >= 4 else "clean")
        
        return self._format_success_response({
            "risk_score": f"{score}/10",
            "categories": ", ".join(cats.keys()) if cats else "None",
            "geo": response.get("geo", {}).get("country", "Unknown"),
            "reason": response.get("reason", "N/A"),
            "reasonDescription": response.get("reasonDescription", "N/A"),
            "report_link": f"https://exchange.xforce.ibmcloud.com/ip/{ip}"
        }, threat_level)
    
    async def cisco_talos(self, ip: str) -> Dict[str, Any]:
        """Check IP on Cisco Talos (Note: No official API, returns placeholder)"""
        # Cisco Talos doesn't have a public API, this is a placeholder
        # In production, you might use web scraping or manual checks
        return self._format_success_response({
            "reputation": "Manual check required",
            "threat_level_desc": "Visit Talos Intelligence for details",
            "category": "N/A",
            "report_link": f"https://talosintelligence.com/reputation_center/lookup?search={ip}",
            "note": "Cisco Talos requires manual verification"
        }, "unknown")
    
    async def ipvoid(self, ip: str) -> Dict[str, Any]:
        """Check IP on IPVoid (Note: No official API, returns placeholder)"""
        # IPVoid doesn't have a public API, placeholder for manual check
        return self._format_success_response({
            "blacklist_status": "Manual check required",
            "detection_rate": "N/A",
            "report_link": f"https://www.ipvoid.com/ip-blacklist-check/",
            "note": "IPVoid requires manual verification or paid API"
        }, "unknown")
    
    async def mxtoolbox(self, ip: str) -> Dict[str, Any]:
        """Check IP on MXToolbox (supports both IPv4 and IPv6)"""
        if not config.MXTOOLBOX_API_KEY:
            return self._format_success_response({
                "blacklist_check": "Manual check required",
                "reverse_dns": "N/A",
                "report_link": f"https://mxtoolbox.com/SuperTool.aspx?action=blacklist:{ip}",
                "note": "MXToolbox API key not configured"
            }, "unknown")
        
        # MXToolbox API endpoint for blacklist check
        url = f"https://api.mxtoolbox.com/api/v1/Lookup/blacklist/{ip}"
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
        
        # Parse blacklist results
        failed = response.get("Failed", [])
        blacklist_count = len(failed) if isinstance(failed, list) else 0
        
        threat_level = "malicious" if blacklist_count > 5 else ("suspicious" if blacklist_count > 0 else "clean")
        
        return self._format_success_response({
            "blacklist_count": blacklist_count,
            "blacklists": ", ".join([item.get("Name", "Unknown") for item in failed[:5]]) if isinstance(failed, list) and failed else "None",
            "reverse_dns": response.get("Information", {}).get("ReverseLookup", "N/A") if isinstance(response.get("Information"), dict) else "N/A",
            "mx_status": response.get("Status", "N/A"),
            "report_link": f"https://mxtoolbox.com/SuperTool.aspx?action=blacklist:{ip}"
        }, threat_level)
    
    async def alienvault_otx(self, ip: str) -> Dict[str, Any]:
        """Check IP on AlienVault OTX"""
        if not config.ALIENVAULT_API_KEY:
            return self._format_error_response("API key not configured")
        
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
        headers = {"X-OTX-API-KEY": config.ALIENVAULT_API_KEY}
        
        response = await self._make_request(url, headers=headers)
        
        if "error" in response:
            return self._format_error_response(response["error"])
        
        pulse_count = response.get("pulse_info", {}).get("count", 0)
        
        threat_level = "malicious" if pulse_count > 5 else ("suspicious" if pulse_count > 0 else "clean")
        
        return self._format_success_response({
            "pulse_count": pulse_count,
            "indicator_types": ", ".join(response.get("type_title", "Unknown").split()),
            "country": response.get("country_name", "Unknown"),
            "asn": response.get("asn", "Unknown"),
            "reputation": response.get("reputation", 0),
            "report_link": f"https://otx.alienvault.com/indicator/ip/{ip}"
        }, threat_level)
    
    async def shodan(self, ip: str) -> Dict[str, Any]:
        """Check IP on Shodan"""
        if not config.SHODAN_API_KEY:
            return self._format_error_response("API key not configured")
        
        url = f"https://api.shodan.io/shodan/host/{ip}?key={config.SHODAN_API_KEY}"
        
        response = await self._make_request(url)
        
        if "error" in response:
            return self._format_error_response(response["error"])
        
        ports = response.get("ports", [])
        vulns = response.get("vulns", [])
        
        threat_level = "malicious" if vulns else ("suspicious" if len(ports) > 10 else "clean")
        
        return self._format_success_response({
            "open_ports": ", ".join(map(str, ports[:10])) if ports else "None",
            "total_ports": len(ports),
            "services": ", ".join(response.get("data", [{}])[0].get("product", "Unknown").split()[:3]),
            "organization": response.get("org", "Unknown"),
            "isp": response.get("isp", "Unknown"),
            "location": f"{response.get('city', 'Unknown')}, {response.get('country_name', 'Unknown')}",
            "vulnerabilities": len(vulns),
            "last_update": response.get("last_update", "N/A"),
            "report_link": f"https://www.shodan.io/host/{ip}"
        }, threat_level)
    
    async def proxycheck(self, ip: str) -> Dict[str, Any]:
        """Check IP on ProxyCheck.io"""
        if not config.PROXYCHECK_API_KEY:
            return self._format_error_response("API key not configured")
        
        url = f"https://proxycheck.io/v2/{ip}?key={config.PROXYCHECK_API_KEY}&vpn=1&asn=1&risk=1&seen=1"
        
        response = await self._make_request(url)
        
        if "error" in response or response.get("status") == "error":
            return self._format_error_response(response.get("message", "Unknown error"))
        
        ip_data = response.get(ip, {})
        proxy_type = ip_data.get("type", "unknown")
        risk_score = ip_data.get("risk", 0)
        
        # Get detection flags
        is_proxy = ip_data.get("proxy", "no") == "yes"
        is_vpn = proxy_type == "vpn"
        
        # Determine threat level based on proxy type and risk score
        if (is_proxy or is_vpn) and risk_score > 66:
            threat_level = "malicious"
        elif is_proxy or is_vpn or risk_score > 33:
            threat_level = "suspicious"
        else:
            threat_level = "clean"
        
        return self._format_success_response({
            "detections": {
                "proxy": is_proxy,
                "vpn": is_vpn,
                "compromised": ip_data.get("compromised", False),
                "scraper": proxy_type == "scraper",
                "tor": proxy_type == "tor",
                "hosting": proxy_type in ["hosting", "Business"],
                "anonymous": is_proxy or is_vpn,
                "risk": risk_score,
                "confidence": 100,
                "first_seen": ip_data.get("seen", {}).get("first") if isinstance(ip_data.get("seen"), dict) else None,
                "last_seen": ip_data.get("seen", {}).get("last") if isinstance(ip_data.get("seen"), dict) else None,
                "last_updated": ip_data.get("time", "Unknown")
            },
            "network": {
                "asn": ip_data.get("asn", "Unknown"),
                "range": ip_data.get("range", "Unknown"),
                "hostname": ip_data.get("hostname", None),
                "provider": ip_data.get("provider", "Unknown"),
                "organisation": ip_data.get("organisation", ip_data.get("operator", "Unknown")),
                "type": proxy_type
            },
            "location": {
                "country": ip_data.get("country", "Unknown"),
                "isocode": ip_data.get("isocode", "Unknown"),
                "city": ip_data.get("city", "Unknown")
            },
            "report_link": f"https://proxycheck.io/?ip={ip}"
        }, threat_level)
