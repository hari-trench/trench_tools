# API Configuration Guide

## Overview
This document describes the API configuration for the SOC Tools application. All API keys are stored in the `.env` file and loaded through `config.py`.

## API Keys Configured

### 1. VirusTotal
- **API Key**: Configured ✓
- **Service**: Multi-scanner aggregation service for files, URLs, domains, and IP addresses
- **Rate Limits**: 
  - 4 requests per minute
  - 500 requests per day (Free tier)
- **Usage**: Analyzing IPs, domains, URLs, and file hashes
- **Documentation**: https://developers.virustotal.com/reference/overview

### 2. AbuseIPDB
- **API Key**: Configured ✓
- **Service**: IP address abuse reporting and checking database
- **Rate Limits**: 
  - 1,000 requests per day (Free tier)
  - 60 requests per minute
- **Usage**: IP reputation and abuse reports
- **Documentation**: https://docs.abuseipdb.com/

### 3. IBM X-Force Exchange
- **API Key**: Configured ✓
- **Service**: Threat intelligence platform by IBM
- **Rate Limits**: 
  - 5,000 requests per month (Free tier)
  - 60 requests per minute
- **Usage**: IP reputation, malware analysis, threat intelligence
- **Documentation**: https://api.xforce.ibmcloud.com/doc/

### 4. MXToolbox
- **API Key**: Configured ✓
- **Service**: DNS, email, and blacklist checking tool
- **Rate Limits**: 
  - Varies by subscription tier
  - Default: 60 requests per minute, 1,000 per day
- **Usage**: Domain MX records, DNS health, IP blacklist checking
- **Documentation**: https://mxtoolbox.com/api/docs/

### 5. AlienVault OTX (Open Threat Exchange)
- **API Key**: Configured ✓
- **Service**: Open threat intelligence community
- **Rate Limits**: 
  - 10 requests per second (Free tier)
  - 600 requests per minute
- **Usage**: IP reputation, threat pulse information
- **Documentation**: https://otx.alienvault.com/api

### 6. Shodan (Optional)
- **API Key**: Not configured
- **Service**: Internet-connected device search engine
- **Rate Limits**: 
  - 1 request per second (Free tier)
  - 100 queries per month (Free tier)
- **Usage**: Open ports, services, and vulnerability scanning
- **Documentation**: https://developer.shodan.io/api

### 7. Hybrid Analysis (Optional)
- **API Key**: Not configured
- **Service**: Malware analysis sandbox
- **Rate Limits**: 
  - 200 requests per minute (Depends on subscription)
  - 2,000 requests per day
- **Usage**: File hash analysis and malware detection
- **Documentation**: https://www.hybrid-analysis.com/docs/api/v2

### 8. URLScan.io (Optional)
- **API Key**: Not configured
- **Service**: URL scanning and analysis service
- **Rate Limits**: 
  - 60 requests per minute (Free tier)
  - 1,000 requests per day
- **Usage**: URL reputation and screenshot analysis
- **Documentation**: https://urlscan.io/docs/api/

## Configuration Files

### .env File
Location: `backend/.env`

Contains all API keys. This file is gitignored and should never be committed to version control.

```env
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here
IBM_XFORCE_API_KEY=your_key_here
IBM_XFORCE_PASSWORD=your_password_here
MXTOOLBOX_API_KEY=your_key_here
ALIENVAULT_API_KEY=your_key_here
SHODAN_API_KEY=your_key_here
HYBRID_ANALYSIS_API_KEY=your_key_here
URLSCAN_API_KEY=your_key_here
```

### config.py
Location: `backend/config.py`

Loads environment variables and defines rate limits:

```python
from config import config

# Access API keys
api_key = config.VIRUSTOTAL_API_KEY

# Access rate limits
rate_limits = config.RATE_LIMITS
```

## Rate Limiting

Rate limits are defined in `config.py` and enforced by the `RateLimiter` class in `utils/rate_limiter.py`.

### Rate Limit Tracking
- **Storage**: JSON file at `backend/database/rate_limits.json`
- **Reset Periods**: Daily or monthly depending on the API
- **Automatic Reset**: Counters reset automatically based on the configured period

### Checking Rate Limits
```python
from utils.rate_limiter import RateLimiter

limiter = RateLimiter()

# Check if request can be made
can_request, message = limiter.can_make_request("virustotal")

# Get current usage
usage = limiter.get_usage("virustotal")

# Get all usage statistics
all_usage = limiter.get_all_usage()
```

## Security Best Practices

1. **Never commit .env file**: The `.env` file is already in `.gitignore`
2. **Rotate keys regularly**: Update API keys periodically for security
3. **Monitor usage**: Check the rate limit dashboard to avoid exceeding limits
4. **Use environment variables**: Always load keys from environment, never hardcode
5. **Restrict access**: Keep API keys secure and limit access to authorized personnel

## Adding New API Keys

To add a new API service:

1. Add the key to `.env`:
   ```env
   NEW_SERVICE_API_KEY=your_key_here
   ```

2. Add to `config.py`:
   ```python
   NEW_SERVICE_API_KEY = os.getenv("NEW_SERVICE_API_KEY", "")
   ```

3. Add rate limits to `RATE_LIMITS` dict in `config.py`

4. Update the analyzer to use the key:
   ```python
   from config import config
   
   headers = {"Authorization": config.NEW_SERVICE_API_KEY}
   ```

5. Update `RateLimiter` class if needed

## Troubleshooting

### API Key Not Working
- Verify the key is correctly set in `.env`
- Check for extra spaces or quotes around the key
- Ensure `.env` file is in the `backend/` directory
- Restart the application after updating `.env`

### Rate Limit Errors
- Check current usage: `limiter.get_usage("platform_name")`
- Wait for the reset period
- Upgrade to a paid tier for higher limits
- Manually reset counter if needed: `limiter.reset_platform("platform_name")`

### Missing API Keys
- Optional keys (Shodan, Hybrid Analysis, URLScan) can be left empty
- The application will show "API key not configured" for missing keys
- Core functionality works with the configured keys

## Current Status

| API Service | Status | Rate Limit |
|-------------|--------|------------|
| VirusTotal | ✓ Configured | 4/min, 500/day |
| AbuseIPDB | ✓ Configured | 1000/day |
| IBM X-Force | ✓ Configured | 5000/month |
| MXToolbox | ✓ Configured | 60/min, 1000/day |
| AlienVault OTX | ✓ Configured | 10/sec, 600/min |
| Shodan | ✗ Not configured | 1/sec, 100/month |
| Hybrid Analysis | ✗ Not configured | 200/min, 2000/day |
| URLScan.io | ✗ Not configured | 60/min, 1000/day |

## Support

For issues with API keys or rate limits:
1. Check this documentation
2. Review the API provider's documentation
3. Check application logs for specific error messages
4. Verify your subscription tier with the API provider
