import re
from typing import List, Tuple

class IPExtractor:
    """Extract and validate IPv4 and IPv6 addresses"""
    
    # IPv4 regex pattern
    IPV4_PATTERN = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    
    # IPv6 regex pattern (comprehensive)
    IPV6_PATTERN = r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}\b|\b(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}\b|\b(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}\b|\b[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}\b|\b:(?:(?::[0-9a-fA-F]{1,4}){1,7}|:)\b'
    
    @staticmethod
    def validate_ipv4(ip: str) -> bool:
        """Validate IPv4 address"""
        try:
            parts = ip.split('.')
            if len(parts) != 4:
                return False
            for part in parts:
                num = int(part)
                if num < 0 or num > 255:
                    return False
            return True
        except:
            return False
    
    @staticmethod
    def validate_ipv6(ip: str) -> bool:
        """Validate IPv6 address"""
        try:
            # Simple validation for IPv6 format
            if '::' in ip:
                # Compressed format
                parts = ip.split('::')
                if len(parts) > 2:
                    return False
            
            # Check hex segments
            segments = ip.replace('::', ':').split(':')
            for segment in segments:
                if segment:
                    int(segment, 16)  # Will raise exception if not hex
            
            return True
        except:
            return False
    
    @staticmethod
    def extract_ips_from_text(text: str) -> Tuple[List[str], List[str]]:
        """
        Extract IPv4 and IPv6 addresses from text
        Returns: (ipv4_list, ipv6_list)
        """
        ipv4_addresses = []
        ipv6_addresses = []
        
        # Find all IPv4 addresses
        ipv4_matches = re.findall(IPExtractor.IPV4_PATTERN, text)
        for ip in ipv4_matches:
            if IPExtractor.validate_ipv4(ip) and ip not in ipv4_addresses:
                ipv4_addresses.append(ip)
        
        # Find all IPv6 addresses
        ipv6_matches = re.findall(IPExtractor.IPV6_PATTERN, text)
        for ip in ipv6_matches:
            if IPExtractor.validate_ipv6(ip) and ip not in ipv6_addresses:
                ipv6_addresses.append(ip)
        
        return ipv4_addresses, ipv6_addresses
    
    @staticmethod
    def validate_ip(ip: str) -> Tuple[bool, str]:
        """
        Validate IP address and return type
        Returns: (is_valid, ip_type)
        ip_type: 'ipv4', 'ipv6', or 'invalid'
        """
        ip = ip.strip()
        
        if IPExtractor.validate_ipv4(ip):
            return True, 'ipv4'
        elif IPExtractor.validate_ipv6(ip):
            return True, 'ipv6'
        else:
            return False, 'invalid'
