import asyncio
from typing import Dict, Any
from .base import BaseAnalyzer
from config import config

class HashAnalyzer(BaseAnalyzer):
    """Analyzer for file hashes across multiple platforms"""
    
    async def analyze_all(self, hash_value: str) -> Dict[str, Any]:
        """Run all hash analysis platforms concurrently (only those with configured API keys)"""
        # Build task list based on configured API keys
        task_mapping = []
        
        if config.VIRUSTOTAL_API_KEY:
            task_mapping.append(("virustotal", self.virustotal(hash_value)))
        if config.HYBRID_ANALYSIS_API_KEY:
            task_mapping.append(("hybrid_analysis", self.hybrid_analysis(hash_value)))
        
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
    
    async def virustotal(self, hash_value: str) -> Dict[str, Any]:
        """Check hash on VirusTotal"""
        if not config.VIRUSTOTAL_API_KEY:
            return self._format_error_response("API key not configured")
        
        url = f"https://www.virustotal.com/api/v3/files/{hash_value}"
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
        
        # Get malware names
        results = attributes.get("last_analysis_results", {})
        malware_names = [result.get("result") for result in results.values() if result.get("category") == "malicious"]
        
        return self._format_success_response({
            "detection_ratio": f"{malicious + suspicious}/{total}",
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "malware_names": ", ".join(set(malware_names[:5])) if malware_names else "None",
            "file_type": attributes.get("type_description", "Unknown"),
            "file_size": f"{attributes.get('size', 0) / 1024:.2f} KB",
            "md5": attributes.get("md5", "N/A"),
            "sha1": attributes.get("sha1", "N/A"),
            "sha256": attributes.get("sha256", "N/A"),
            "first_submission": attributes.get("first_submission_date", "N/A"),
            "last_analysis": attributes.get("last_analysis_date", "N/A"),
            "suggested_threat_label": attributes.get("popular_threat_classification", {}).get("suggested_threat_label", "N/A"),
            "report_link": f"https://www.virustotal.com/gui/file/{hash_value}"
        }, threat_level)
    
    async def hybrid_analysis(self, hash_value: str) -> Dict[str, Any]:
        """Check hash on Hybrid Analysis"""
        if not config.HYBRID_ANALYSIS_API_KEY:
            return self._format_error_response("API key not configured")
        
        # Hybrid Analysis API endpoint
        url = f"https://www.hybrid-analysis.com/api/v2/search/hash"
        headers = {
            "api-key": config.HYBRID_ANALYSIS_API_KEY,
            "User-Agent": "Falcon Sandbox"
        }
        
        # Using POST for hash search
        response = await self._make_request(url, headers=headers, method="POST", data={"hash": hash_value})
        
        if "error" in response:
            return self._format_error_response(response["error"])
        
        if not response or len(response) == 0:
            return self._format_error_response("Hash not found")
        
        # Get first result
        result = response[0] if isinstance(response, list) else response
        
        threat_score = result.get("threat_score", 0)
        verdict = result.get("verdict", "unknown")
        
        threat_level = "malicious" if verdict == "malicious" or threat_score > 70 else \
                      ("suspicious" if verdict == "suspicious" or threat_score > 30 else "clean")
        
        return self._format_success_response({
            "threat_score": f"{threat_score}/100",
            "verdict": verdict.capitalize(),
            "environment": result.get("environment_description", "N/A"),
            "analysis_date": result.get("analysis_start_time", "N/A"),
            "file_type": result.get("type", "Unknown"),
            "file_size": f"{result.get('size', 0) / 1024:.2f} KB",
            "av_detect": result.get("av_detect", "0%"),
            "vx_family": result.get("vx_family", "None"),
            "report_link": f"https://www.hybrid-analysis.com/sample/{hash_value}"
        }, threat_level)
    
    async def filescan_io(self, hash_value: str) -> Dict[str, Any]:
        """Check hash on FileScan.IO (Note: No public API, placeholder)"""
        # FileScan.IO doesn't have a public API
        return self._format_success_response({
            "detection_status": "Manual check required",
            "report_link": f"https://www.filescan.io/search?query={hash_value}",
            "note": "FileScan.IO requires manual verification or contact for API access"
        }, "unknown")
