import aiohttp
import asyncio
from typing import Dict, Any
from datetime import datetime

class BaseAnalyzer:
    """Base class for all platform analyzers"""
    
    def __init__(self):
        self.timeout = aiohttp.ClientTimeout(total=30)
        
    async def _make_request(self, url: str, headers: dict = None, method: str = "GET", data: dict = None) -> Dict[str, Any]:
        """Make an async HTTP request with error handling"""
        try:
            async with aiohttp.ClientSession(timeout=self.timeout) as session:
                if method == "GET":
                    async with session.get(url, headers=headers) as response:
                        if response.status == 200:
                            return await response.json()
                        elif response.status == 204:
                            return {"status": "no_content"}
                        else:
                            return {"error": f"HTTP {response.status}"}
                elif method == "POST":
                    async with session.post(url, headers=headers, json=data) as response:
                        if response.status in [200, 201]:
                            return await response.json()
                        else:
                            return {"error": f"HTTP {response.status}"}
        except asyncio.TimeoutError:
            return {"error": "Request timeout"}
        except Exception as e:
            return {"error": str(e)}
    
    def _format_error_response(self, error_msg: str) -> Dict[str, Any]:
        """Format error response consistently"""
        return {
            "status": "error",
            "error": error_msg,
            "threat_level": "unknown",
            "response_time": 0,
            "timestamp": datetime.now().isoformat()
        }
    
    def _format_success_response(self, data: Dict[str, Any], threat_level: str = "clean") -> Dict[str, Any]:
        """Format success response consistently"""
        return {
            "status": "success",
            "threat_level": threat_level,
            **data,
            "timestamp": datetime.now().isoformat()
        }
