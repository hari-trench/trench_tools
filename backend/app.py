from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
import asyncio
from datetime import datetime

from analyzers.ip_analyzers import IPAnalyzer
from analyzers.hash_analyzers import HashAnalyzer
from analyzers.domain_analyzers import DomainAnalyzer
from analyzers.url_analyzers import URLAnalyzer
from utils.file_parser import FileParser
from utils.ip_extractor import IPExtractor
from utils.rate_limiter import RateLimiter

app = FastAPI(title="Trench SOC Tools API", version="1.0.0")

# CORS configuration - Update with your GitHub Pages URL later
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Update in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Rate Limiter
rate_limiter = RateLimiter()

# Request Models
class AnalyzeRequest(BaseModel):
    inputs: List[str]

class ValidateIPsRequest(BaseModel):
    ips: List[str]

# Response Model
class AnalyzeResponse(BaseModel):
    input: str
    type: str
    results: dict
    consensus: dict
    timestamp: str

# Helper function for consensus calculation
def calculate_consensus(platform_results: dict) -> dict:
    """Calculate consensus threat assessment from all platform results"""
    clean_count = 0
    suspicious_count = 0
    malicious_count = 0
    total_count = 0
    
    for platform, result in platform_results.items():
        if result.get("status") == "success":
            threat_level = result.get("threat_level", "").lower()
            total_count += 1
            
            if threat_level == "clean":
                clean_count += 1
            elif threat_level == "suspicious":
                suspicious_count += 1
            elif threat_level == "malicious":
                malicious_count += 1
    
    if total_count == 0:
        return {
            "overall_status": "unknown",
            "total_tools": 0,
            "clean": 0,
            "suspicious": 0,
            "malicious": 0,
            "recommendation": "No analysis results available"
        }
    
    # Determine overall status based on counts
    malicious_percentage = (malicious_count / total_count) * 100
    clean_percentage = (clean_count / total_count) * 100
    
    if malicious_percentage >= 50:
        overall_status = "MALICIOUS"
        recommendation = "Block immediately"
    elif malicious_count >= 1 or (suspicious_count / total_count * 100) >= 50:
        overall_status = "SUSPICIOUS"
        recommendation = "Investigate further"
    elif clean_percentage >= 70:
        overall_status = "CLEAN"
        recommendation = "No threats detected"
    else:
        overall_status = "SUSPICIOUS"
        recommendation = "Investigate further"
    
    return {
        "overall_status": overall_status,
        "total_tools": total_count,
        "clean": clean_count,
        "suspicious": suspicious_count,
        "malicious": malicious_count,
        "recommendation": recommendation
    }

@app.get("/")
async def root():
    return {"message": "Trench SOC Tools API", "status": "active"}

@app.get("/api/health")
async def health_check():
    retu# Limit to 50 IPs

@app.post("/api/upload-file")
async def upload_file(file: UploadFile = File(...)):
    """Upload file and extract IP addresses"""
    try:
        # Check file extension
        filename = file.filename.lower()
        allowed_extensions = ['.csv', '.xlsx', '.xls', '.txt', '.docx']
        
        if not any(filename.endswith(ext) for ext in allowed_extensions):
            raise HTTPException(
                status_code=400, 
                detail=f"Unsupported file format. Allowed: {', '.join(allowed_extensions)}"
            )
        
        # Read file content
        content = await file.read()
        
        # Parse file and extract IPs
        result = FileParser.parse_file(file.filename, content)
        
        # Limit to 50 IPs
        all_ips = result["all_ips"][:50]
        
        return {
            "success": True,
            "filename": file.filename,
            "total_found": result["total"],
            "ipv4_count": len(result["ipv4"]),
            "ipv6_count": len(result["ipv6"]),
            "extracted_ips": all_ips,
            "limited_to_50": result["total"] > 50,
            "message": f"Extracted {len(all_ips)} IPs (limited to 50)" if result["total"] > 50 else f"Extracted {len(all_ips)} IPs"
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error processing file: {str(e)}")

@app.post("/api/validate-ips")
async def validate_ips(request: ValidateIPsRequest):
    """Validate IP addresses (IPv4 and IPv6)"""
    try:
        results = []
        
        for ip in request.ips:
            is_valid, ip_type = IPExtractor.validate_ip(ip)
            results.append({
                "ip": ip,
                "valid": is_valid,
                "type": ip_type
            })
        
        valid_count = sum(1 for r in results if r["valid"])
        ipv4_count = sum(1 for r in results if r["type"] == "ipv4")
        ipv6_count = sum(1 for r in results if r["type"] == "ipv6")
        
        return {
            "results": results,
            "total": len(results),
            "valid": valid_count,
            "invalid": len(results) - valid_count,
            "ipv4": ipv4_count,
            "ipv6": ipv6_count
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/rate-limits")
async def get_rate_limits():
    """Get current rate limit usage for all platforms"""
    try:
        from config import config
        
        usage = rate_limiter.get_all_usage()
        
        # Filter to only show platforms with configured API keys
        configured_platforms = {}
        api_key_mapping = {
            "virustotal": config.VIRUSTOTAL_API_KEY,
            "abuseipdb": config.ABUSEIPDB_API_KEY,
            "ibm_xforce": config.IBM_XFORCE_API_KEY,
            "mxtoolbox": config.MXTOOLBOX_API_KEY,
            "alienvault_otx": config.ALIENVAULT_API_KEY,
            "shodan": config.SHODAN_API_KEY,
            "hybrid_analysis": config.HYBRID_ANALYSIS_API_KEY,
            "urlscan_io": config.URLSCAN_API_KEY,
            "proxycheck": config.PROXYCHECK_API_KEY,
        }
        
        for platform, data in usage.items():
            # Only include if API key is configured and not a manual-only platform
            if platform in api_key_mapping and api_key_mapping[platform]:
                if not data.get("manual", False):
                    configured_platforms[platform] = data
        
        return {
            "success": True,
            "platforms": configured_platforms,
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/rate-limits/{platform}")
async def get_platform_rate_limit(platform: str):
    """Get rate limit usage for specific platform"""
    try:
        usage = rate_limiter.get_usage(platform)
        
        if usage is None:
            raise HTTPException(status_code=404, detail=f"Platform '{platform}' not found")
        
        return {
            "success": True,
            "platform": platform,
            "usage": usage,
            "timestamp": datetime.now().isoformat()
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/estimate-usage")
async def estimate_usage(request: AnalyzeRequest):
    """Estimate API usage for given inputs"""
    try:
        input_count = len(request.inputs)
        
        if input_count > 50:
            raise HTTPException(status_code=400, detail="Maximum 50 items can be analyzed at once")
        
        # Get current usage
        all_usage = rate_limiter.get_all_usage()
        
        # Estimate usage per platform
        estimates = {}
        warnings = []
        
        for platform, usage in all_usage.items():
            if usage and not usage.get("manual", False):
                estimated_usage = usage["used"] + input_count
                remaining_after = usage["remaining"] - input_count
                
                estimates[platform] = {
                    "current_used": usage["used"],
                    "estimated_usage": estimated_usage,
                    "remaining_before": usage["remaining"],
                    "remaining_after": remaining_after,
                    "will_exceed": remaining_after < 0
                }
                
                if remaining_after < 0:
                    warnings.append(f"{usage['platform']}: Not enough quota (need {input_count}, have {usage['remaining']})")
                elif remaining_after < 10:
                    warnings.append(f"{usage['platform']}: Low quota after analysis ({remaining_after} remaining)")
        
        return {
            "success": True,
            "input_count": input_count,
            "estimates": estimates,
            "warnings": warnings,
            "can_proceed": len([w for w in warnings if "Not enough quota" in w]) == 0
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/analyze/ip", response_model=List[AnalyzeResponse])
async def analyze_ips(request: AnalyzeRequest):
    """Analyze one or multiple IP addresses across all platforms"""
    try:
        if len(request.inputs) > 50:
            raise HTTPException(status_code=400, detail="Maximum 50 IPs can be analyzed at once")
        
        analyzer = IPAnalyzer()
        results = []
        
        # Track rate limit usage
        platforms = ["virustotal", "abuseipdb", "ibm_xforce", "mxtoolbox", "alienvault_otx", "proxycheck"]
        for platform in platforms:
            rate_limiter.increment(platform, len(request.inputs))
        
        for ip in request.inputs:
            ip = ip.strip()
            if not ip:
                continue
            
            # Validate IP format
            is_valid, ip_type = IPExtractor.validate_ip(ip)
            if not is_valid:
                results.append({
                    "input": ip,
                    "type": "ip",
                    "results": {"error": f"Invalid IP format: {ip}"},
                    "timestamp": datetime.now().isoformat()
                })
                continue
                
            platform_results = await analyzer.analyze_all(ip)
            consensus = calculate_consensus(platform_results)
            
            results.append({
                "input": ip,
                "type": "ip",
                "results": platform_results,
                "consensus": consensus,
                "timestamp": datetime.now().isoformat()
            })
        
        return results
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/analyze/hash", response_model=List[AnalyzeResponse])
async def analyze_hashes(request: AnalyzeRequest):
    """Analyze one or multiple file hashes across all platforms"""
    try:
        analyzer = HashAnalyzer()
        results = []
        
        for hash_value in request.inputs:
            hash_value = hash_value.strip()
            if not hash_value:
                continue
                
            platform_results = await analyzer.analyze_all(hash_value)
            consensus = calculate_consensus(platform_results)
            
            results.append({
                "input": hash_value,
                "type": "hash",
                "results": platform_results,
                "consensus": consensus,
                "timestamp": datetime.now().isoformat()
            })
        
        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/analyze/domain", response_model=List[AnalyzeResponse])
async def analyze_domains(request: AnalyzeRequest):
    """Analyze one or multiple domains across all platforms"""
    try:
        analyzer = DomainAnalyzer()
        results = []
        
        for domain in request.inputs:
            domain = domain.strip()
            if not domain:
                continue
                
            platform_results = await analyzer.analyze_all(domain)
            consensus = calculate_consensus(platform_results)
            
            results.append({
                "input": domain,
                "type": "domain",
                "results": platform_results,
                "consensus": consensus,
                "timestamp": datetime.now().isoformat()
            })
        
        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/analyze/url", response_model=List[AnalyzeResponse])
async def analyze_urls(request: AnalyzeRequest):
    """Analyze one or multiple URLs across all platforms"""
    try:
        analyzer = URLAnalyzer()
        results = []
        
        for url in request.inputs:
            url = url.strip()
            if not url:
                continue
                
            platform_results = await analyzer.analyze_all(url)
            consensus = calculate_consensus(platform_results)
            
            results.append({
                "input": url,
                "type": "url",
                "results": platform_results,
                "consensus": consensus,
                "timestamp": datetime.now().isoformat()
            })
        
        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/reanalyze/virustotal/{analysis_type}")
async def reanalyze_virustotal(analysis_type: str, request: AnalyzeRequest):
    """Re-analyze an item on VirusTotal only"""
    try:
        if len(request.inputs) != 1:
            raise HTTPException(status_code=400, detail="Exactly one input required for re-analysis")
        
        input_value = request.inputs[0].strip()
        
        if analysis_type == "ip":
            analyzer = IPAnalyzer()
            result = await analyzer.virustotal_reanalyze(input_value)
        elif analysis_type == "hash":
            analyzer = HashAnalyzer()
            result = await analyzer.virustotal_reanalyze(input_value) if hasattr(analyzer, 'virustotal_reanalyze') else await analyzer.virustotal(input_value)
        elif analysis_type == "domain":
            analyzer = DomainAnalyzer()
            result = await analyzer.virustotal_reanalyze(input_value) if hasattr(analyzer, 'virustotal_reanalyze') else await analyzer.virustotal(input_value)
        elif analysis_type == "url":
            analyzer = URLAnalyzer()
            result = await analyzer.virustotal_reanalyze(input_value) if hasattr(analyzer, 'virustotal_reanalyze') else await analyzer.virustotal(input_value)
        else:
            raise HTTPException(status_code=400, detail="Invalid analysis type")
        
        # Track rate limit
        rate_limiter.increment("virustotal", 1)
        
        return {
            "success": True,
            "platform": "virustotal",
            "result": result,
            "timestamp": datetime.now().isoformat()
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
