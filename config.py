import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    """Configuration class for API keys and settings"""
    
    # API Keys - Load from environment variables
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
    IBM_XFORCE_API_KEY = os.getenv("IBM_XFORCE_API_KEY", "")
    IBM_XFORCE_PASSWORD = os.getenv("IBM_XFORCE_PASSWORD", "")
    MXTOOLBOX_API_KEY = os.getenv("MXTOOLBOX_API_KEY", "")
    SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
    ALIENVAULT_API_KEY = os.getenv("ALIENVAULT_API_KEY", "")
    HYBRID_ANALYSIS_API_KEY = os.getenv("HYBRID_ANALYSIS_API_KEY", "")
    URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY", "")
    PROXYCHECK_API_KEY = os.getenv("PROXYCHECK_API_KEY", "")
    
    # Rate Limits (requests per minute unless specified)
    RATE_LIMITS = {
        "virustotal": {
            "requests_per_minute": 4,  # Free tier: 4 requests/min
            "daily_limit": 500  # Free tier: 500 requests/day
        },
        "abuseipdb": {
            "requests_per_day": 1000,  # Free tier: 1000 requests/day
            "requests_per_minute": 60
        },
        "ibm_xforce": {
            "requests_per_month": 5000,  # Free tier: 5000 requests/month
            "requests_per_minute": 60
        },
        "mxtoolbox": {
            "requests_per_minute": 60,  # Depends on subscription tier
            "requests_per_day": 1000
        },
        "alienvault_otx": {
            "requests_per_second": 10,  # Free tier: 10 requests/sec
            "requests_per_minute": 600
        },
        "shodan": {
            "requests_per_second": 1,  # Free tier: 1 request/sec
            "requests_per_minute": 60
        },
        "hybrid_analysis": {
            "requests_per_minute": 200,  # Depends on subscription
            "requests_per_day": 2000
        },
        "urlscan": {
            "requests_per_minute": 60,  # Free tier limits
            "requests_per_day": 1000
        },
        "proxycheck": {
            "requests_per_minute": 60,  # Free tier
            "requests_per_day": 1000
        }
    }
    
    # Request settings
    REQUEST_TIMEOUT = 30  # seconds
    MAX_CONCURRENT_REQUESTS = 10
    RETRY_ATTEMPTS = 3
    RETRY_DELAY = 1  # seconds
    
    # Caching
    CACHE_ENABLED = True
    CACHE_TTL = 3600  # 1 hour in seconds

config = Config()
