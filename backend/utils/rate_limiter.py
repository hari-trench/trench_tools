import json
import os
from datetime import datetime, timedelta
from typing import Dict, Any, Tuple, List
from pathlib import Path
from config import config

class RateLimiter:
    """Track API usage and rate limits"""
    
    # Platform rate limits (from config with fallback defaults)
    RATE_LIMITS = {
        "virustotal": {
            "limit": config.RATE_LIMITS.get("virustotal", {}).get("daily_limit", 500),
            "period": "day",
            "name": "VirusTotal",
            "requests_per_minute": config.RATE_LIMITS.get("virustotal", {}).get("requests_per_minute", 4)
        },
        "abuseipdb": {
            "limit": config.RATE_LIMITS.get("abuseipdb", {}).get("requests_per_day", 1000),
            "period": "day",
            "name": "AbuseIPDB",
            "requests_per_minute": config.RATE_LIMITS.get("abuseipdb", {}).get("requests_per_minute", 60)
        },
        "ibm_xforce": {
            "limit": config.RATE_LIMITS.get("ibm_xforce", {}).get("requests_per_month", 5000),
            "period": "month",
            "name": "IBM XForce",
            "requests_per_minute": config.RATE_LIMITS.get("ibm_xforce", {}).get("requests_per_minute", 60)
        },
        "shodan": {
            "limit": 100,
            "period": "month",
            "name": "Shodan",
            "requests_per_minute": config.RATE_LIMITS.get("shodan", {}).get("requests_per_minute", 60)
        },
        "alienvault_otx": {
            "limit": 10000,
            "period": "day",
            "name": "AlienVault OTX",
            "requests_per_minute": config.RATE_LIMITS.get("alienvault_otx", {}).get("requests_per_minute", 600)
        },
        "urlscan_io": {
            "limit": config.RATE_LIMITS.get("urlscan", {}).get("requests_per_day", 1000),
            "period": "day",
            "name": "URLScan.io",
            "requests_per_minute": config.RATE_LIMITS.get("urlscan", {}).get("requests_per_minute", 60)
        },
        "hybrid_analysis": {
            "limit": config.RATE_LIMITS.get("hybrid_analysis", {}).get("requests_per_day", 2000),
            "period": "day",
            "name": "Hybrid Analysis",
            "requests_per_minute": config.RATE_LIMITS.get("hybrid_analysis", {}).get("requests_per_minute", 200)
        },
        "mxtoolbox": {
            "limit": config.RATE_LIMITS.get("mxtoolbox", {}).get("requests_per_day", 1000),
            "period": "day",
            "name": "MXToolbox",
            "requests_per_minute": config.RATE_LIMITS.get("mxtoolbox", {}).get("requests_per_minute", 60)
        },
        "proxycheck": {
            "limit": config.RATE_LIMITS.get("proxycheck", {}).get("requests_per_day", 1000),
            "period": "day",
            "name": "ProxyCheck.io",
            "requests_per_minute": config.RATE_LIMITS.get("proxycheck", {}).get("requests_per_minute", 60)
        },
        "cisco_talos": {"limit": 0, "period": "day", "name": "Cisco Talos", "manual": True, "requests_per_minute": 0},
        "ipvoid": {"limit": 0, "period": "day", "name": "IP Void", "manual": True, "requests_per_minute": 0},
        "urlvoid": {"limit": 0, "period": "day", "name": "URLVoid", "manual": True, "requests_per_minute": 0},
        "browserling": {"limit": 0, "period": "day", "name": "Browserling", "manual": True, "requests_per_minute": 0},
        "filescan_io": {"limit": 0, "period": "day", "name": "FileScan.IO", "manual": True, "requests_per_minute": 0},
    }
    
    def __init__(self, db_path: str = None):
        if db_path is None:
            db_path = Path(__file__).parent.parent / "database" / "rate_limits.json"
        
        self.db_path = db_path
        self._ensure_db_exists()
    
    def _ensure_db_exists(self):
        """Create database file if it doesn't exist"""
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        
        if not os.path.exists(self.db_path):
            initial_data = {}
            for platform, config in self.RATE_LIMITS.items():
                initial_data[platform] = {
                    "used": 0,
                    "limit": config["limit"],
                    "period": config["period"],
                    "reset_time": self._get_reset_time(config["period"]),
                    "manual": config.get("manual", False)
                }
            
            with open(self.db_path, 'w') as f:
                json.dump(initial_data, f, indent=2)
    
    def _get_reset_time(self, period: str) -> str:
        """Calculate next reset time"""
        now = datetime.now()
        
        if period == "day":
            # Reset at midnight
            reset = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        elif period == "month":
            # Reset on first day of next month
            if now.month == 12:
                reset = now.replace(year=now.year + 1, month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
            else:
                reset = now.replace(month=now.month + 1, day=1, hour=0, minute=0, second=0, microsecond=0)
        else:
            reset = now + timedelta(days=1)
        
        return reset.isoformat()
    
    def _load_data(self) -> Dict[str, Any]:
        """Load rate limit data from file"""
        try:
            with open(self.db_path, 'r') as f:
                return json.load(f)
        except:
            self._ensure_db_exists()
            with open(self.db_path, 'r') as f:
                return json.load(f)
    
    def _save_data(self, data: Dict[str, Any]):
        """Save rate limit data to file"""
        with open(self.db_path, 'w') as f:
            json.dump(data, f, indent=2)
    
    def _check_reset(self, platform_data: Dict[str, Any]) -> Dict[str, Any]:
        """Check if counter should be reset"""
        reset_time = datetime.fromisoformat(platform_data["reset_time"])
        now = datetime.now()
        
        if now >= reset_time:
            platform_data["used"] = 0
            platform_data["reset_time"] = self._get_reset_time(platform_data["period"])
        
        return platform_data
    
    def increment(self, platform: str, count: int = 1):
        """Increment usage counter for a platform"""
        data = self._load_data()
        
        if platform in data:
            data[platform] = self._check_reset(data[platform])
            data[platform]["used"] += count
            self._save_data(data)
    
    def get_usage(self, platform: str) -> Dict[str, Any]:
        """Get current usage for a platform"""
        data = self._load_data()
        
        if platform in data:
            platform_data = self._check_reset(data[platform])
            self._save_data(data)
            
            remaining = platform_data["limit"] - platform_data["used"]
            percentage = (platform_data["used"] / platform_data["limit"] * 100) if platform_data["limit"] > 0 else 0
            
            return {
                "platform": self.RATE_LIMITS[platform]["name"],
                "used": platform_data["used"],
                "limit": platform_data["limit"],
                "remaining": remaining,
                "percentage": round(percentage, 1),
                "reset_time": platform_data["reset_time"],
                "manual": platform_data.get("manual", False)
            }
        
        return None
    
    def get_all_usage(self) -> Dict[str, Any]:
        """Get usage for all platforms"""
        data = self._load_data()
        result = {}
        
        for platform in data.keys():
            result[platform] = self.get_usage(platform)
        
        return result
    
    def can_make_request(self, platform: str, count: int = 1) -> Tuple[bool, str]:
        """Check if request can be made within rate limit"""
        usage = self.get_usage(platform)
        
        if usage is None:
            return True, "Platform not tracked"
        
        if usage["manual"]:
            return True, "Manual check required"
        
        if usage["remaining"] >= count:
            return True, f"{usage['remaining']} requests remaining"
        else:
            return False, f"Rate limit exceeded. Resets at {usage['reset_time']}"
    
    def reset_platform(self, platform: str):
        """Manually reset a platform's counter"""
        data = self._load_data()
        
        if platform in data:
            data[platform]["used"] = 0
            data[platform]["reset_time"] = self._get_reset_time(data[platform]["period"])
            self._save_data(data)
    
    def estimate_usage(self, platforms: List[str], input_count: int) -> Dict[str, int]:
        """Estimate API usage for given platforms and input count"""
        estimate = {}
        
        for platform in platforms:
            if platform in self.RATE_LIMITS:
                estimate[platform] = input_count
        
        return estimate
