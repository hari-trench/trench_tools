"""
Trench SOC Tools - Streamlit Version
Multi-platform threat intelligence analysis tool for SOC teams
"""

import streamlit as st
import asyncio
import os
from datetime import datetime
from typing import List, Dict, Any
import json

# Page configuration
st.set_page_config(
    page_title="Trench SOC Tools",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Load API keys from Streamlit secrets FIRST before importing analyzers
def load_api_keys():
    """Load API keys from Streamlit secrets or .env file"""
    if hasattr(st, 'secrets') and 'api_keys' in st.secrets:
        # Load from Streamlit secrets (for cloud deployment)
        for key, value in st.secrets['api_keys'].items():
            if value:  # Only set non-empty values
                os.environ[key] = value

# Load API keys BEFORE importing anything that uses config
load_api_keys()

# Now import analyzers and utilities (they will use the API keys we just set)
from analyzers.ip_analyzers import IPAnalyzer
from analyzers.hash_analyzers import HashAnalyzer
from analyzers.domain_analyzers import DomainAnalyzer
from analyzers.url_analyzers import URLAnalyzer
from utils.file_parser import FileParser
from utils.ip_extractor import IPExtractor
from utils.rate_limiter import RateLimiter

# Initialize session state
if 'rate_limiter' not in st.session_state:
    st.session_state.rate_limiter = RateLimiter()

if 'analysis_results' not in st.session_state:
    st.session_state.analysis_results = []

if 'selected_category' not in st.session_state:
    st.session_state.selected_category = "IP Address"

# Helper functions
def calculate_consensus(platform_results: Dict[str, Any]) -> Dict[str, Any]:
    """Calculate consensus threat assessment from platform results"""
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
    
    # Determine overall status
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

async def analyze_inputs(inputs: List[str], analysis_type: str) -> List[Dict[str, Any]]:
    """Analyze inputs based on type"""
    results = []
    
    # Select appropriate analyzer
    if analysis_type == "IP Address":
        analyzer = IPAnalyzer()
    elif analysis_type == "File Hash":
        analyzer = HashAnalyzer()
    elif analysis_type == "Domain":
        analyzer = DomainAnalyzer()
    elif analysis_type == "URL":
        analyzer = URLAnalyzer()
    else:
        return results
    
    # Analyze each input
    for input_item in inputs:
        input_item = input_item.strip()
        if not input_item:
            continue
            
        try:
            platform_results = await analyzer.analyze_all(input_item)
            consensus = calculate_consensus(platform_results)
            
            results.append({
                "input": input_item,
                "type": analysis_type,
                "results": platform_results,
                "consensus": consensus,
                "timestamp": datetime.now().isoformat()
            })
        except Exception as e:
            st.error(f"Error analyzing {input_item}: {str(e)}")
    
    return results

def display_results(results: List[Dict[str, Any]]):
    """Display analysis results"""
    for idx, result in enumerate(results):
        consensus = result["consensus"]
        
        # Overall assessment card
        with st.container():
            st.markdown("---")
            
            # Header with input and timestamp
            col1, col2 = st.columns([3, 1])
            with col1:
                st.subheader(f"🔍 {result['input']}")
            with col2:
                st.caption(f"Analyzed: {result['timestamp'][:19]}")
            
            # Consensus metrics
            col1, col2, col3, col4 = st.columns(4)
            
            # Status indicator
            status = consensus["overall_status"]
            if status == "CLEAN":
                status_color = "🟢"
            elif status == "SUSPICIOUS":
                status_color = "🟡"
            elif status == "MALICIOUS":
                status_color = "🔴"
            else:
                status_color = "⚪"
            
            with col1:
                st.metric("Status", f"{status_color} {status}")
            with col2:
                st.metric("Clean", consensus["clean"], 
                         delta=None if consensus["clean"] == 0 else "✓")
            with col3:
                st.metric("Suspicious", consensus["suspicious"],
                         delta=None if consensus["suspicious"] == 0 else "⚠")
            with col4:
                st.metric("Malicious", consensus["malicious"],
                         delta=None if consensus["malicious"] == 0 else "⚠")
            
            # Recommendation
            st.info(f"**Recommendation:** {consensus['recommendation']}")
            
            # Platform results in expander
            with st.expander(f"📊 View Detailed Results ({consensus['total_tools']} platforms)"):
                for platform, data in result["results"].items():
                    platform_name = platform.replace('_', ' ').title()
                    
                    if data.get("status") == "success":
                        threat = data.get("threat_level", "Unknown")
                        
                        # Platform header
                        col1, col2 = st.columns([2, 1])
                        with col1:
                            st.markdown(f"**{platform_name}**")
                        with col2:
                            if threat.lower() == "clean":
                                st.success(threat.upper())
                            elif threat.lower() == "suspicious":
                                st.warning(threat.upper())
                            elif threat.lower() == "malicious":
                                st.error(threat.upper())
                        
                        # Platform data
                        data_copy = data.copy()
                        data_copy.pop("status", None)
                        data_copy.pop("threat_level", None)
                        
                        st.json(data_copy, expanded=False)
                    elif data.get("status") == "N/A":
                        # Informational/Manual check required
                        st.info(f"**{platform_name}** - Manual Check Required")
                        
                        # Show available data
                        data_copy = data.copy()
                        data_copy.pop("status", None)
                        data_copy.pop("threat_level", None)
                        data_copy.pop("timestamp", None)
                        
                        st.json(data_copy, expanded=False)
                    else:
                        # Show error with more details
                        error_msg = data.get('message', data.get('error', 'Unknown error'))
                        st.error(f"**{platform_name}**")
                        st.caption(f"❌ Error: {error_msg}")
                        
                        # Show full error data for debugging
                        if st.checkbox(f"Show debug info for {platform_name}", key=f"debug_{platform}_{result['input']}"):
                            st.json(data)
                    
                    st.markdown("---")

def display_rate_limits():
    """Display rate limit dashboard in sidebar"""
    st.sidebar.markdown("---")
    st.sidebar.subheader("📊 API Rate Limits")
    
    usage = st.session_state.rate_limiter.get_all_usage()
    
    if not usage:
        st.sidebar.info("No rate limit data available")
        return
    
    # Filter to configured platforms
    from config import config
    configured_platforms = {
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
    
    for platform, api_key in configured_platforms.items():
        if api_key and platform in usage:
            data = usage[platform]
            
            # Calculate progress
            used = data.get("used", 0)
            limit = data.get("limit", 1)
            remaining = data.get("remaining", 0)
            progress = used / limit if limit > 0 else 0
            
            # Display platform name with emoji
            platform_name = platform.replace("_", " ").title()
            
            # Color indicator based on usage
            if progress < 0.5:
                color_indicator = "🟢"
            elif progress < 0.8:
                color_indicator = "🟡"
            else:
                color_indicator = "🔴"
            
            st.sidebar.markdown(f"{color_indicator} **{platform_name}**")
            
            # Progress bar with color
            st.sidebar.progress(progress)
            
            # Stats in columns
            col1, col2 = st.sidebar.columns(2)
            with col1:
                st.caption(f"Used: {used}")
            with col2:
                st.caption(f"Left: {remaining}")
            
            # Limit and reset time
            st.sidebar.caption(f"Limit: {limit} | Resets: {data.get('reset_time', 'Unknown')[:10]}")
            
            st.sidebar.markdown("")

# Main app
def main():
    # Header
    st.title("🛡️ Trench SOC Tools")
    st.markdown("**Multi-platform threat intelligence analysis for SOC teams**")
    
    # Sidebar - Category selection
    st.sidebar.title("Analysis Category")
    
    categories = {
        "IP Address": "🌐",
        "File Hash": "#️⃣",
        "Domain": "🌍",
        "URL": "🔗"
    }
    
    selected_category = st.sidebar.radio(
        "Select analysis type:",
        list(categories.keys()),
        index=list(categories.keys()).index(st.session_state.selected_category),
        format_func=lambda x: f"{categories[x]} {x}"
    )
    
    st.session_state.selected_category = selected_category
    
    # Display rate limits in sidebar
    if st.sidebar.checkbox("Show Rate Limits", value=True):
        display_rate_limits()
    
    # Refresh button
    if st.sidebar.button("🔄 Refresh Rate Limits"):
        st.session_state.rate_limiter = RateLimiter()
        st.rerun()
    
    # Main content
    st.markdown("---")
    st.header(f"{categories[selected_category]} {selected_category} Analysis")
    
    # Tabs for manual input vs file upload
    tab1, tab2 = st.tabs(["📝 Manual Input", "📁 File Upload"])
    
    with tab1:
        st.markdown(f"### Enter {selected_category}es to Analyze")
        
        if selected_category == "IP Address":
            st.info("💡 Enter IP addresses (one per line). Supports both IPv4 and IPv6. Maximum 50 IPs.")
            placeholder = "8.8.8.8\n1.1.1.1\n2001:db8::1"
        elif selected_category == "File Hash":
            st.info("💡 Enter file hashes (MD5, SHA1, SHA256) one per line. Maximum 50 hashes.")
            placeholder = "44d88612fea8a8f36de82e1278abb02f\n275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        elif selected_category == "Domain":
            st.info("💡 Enter domains (one per line). Maximum 50 domains.")
            placeholder = "example.com\ngoogle.com\nmalicious-site.net"
        elif selected_category == "URL":
            st.info("💡 Enter URLs (one per line). Maximum 50 URLs.")
            placeholder = "https://example.com\nhttps://suspicious-link.com/page"
        
        manual_input = st.text_area(
            "Input:",
            height=200,
            placeholder=placeholder,
            label_visibility="collapsed"
        )
        
        # Input counter
        if manual_input:
            inputs = [line.strip() for line in manual_input.split('\n') if line.strip()]
            input_count = len(inputs)
            
            if input_count > 50:
                st.error(f"⚠️ Too many inputs: {input_count}/50. Please reduce to 50 or fewer.")
            elif input_count > 40:
                st.warning(f"⚠️ {input_count}/50 inputs (approaching limit)")
            else:
                st.success(f"✅ {input_count}/50 inputs")
        
        analyze_button = st.button("🔍 Analyze", type="primary", use_container_width=True)
        
        if analyze_button and manual_input:
            inputs = [line.strip() for line in manual_input.split('\n') if line.strip()]
            
            if len(inputs) > 50:
                st.error("Maximum 50 inputs allowed. Please reduce your input.")
            else:
                with st.spinner(f"Analyzing {len(inputs)} {selected_category.lower()}(s)..."):
                    # Run analysis
                    results = asyncio.run(analyze_inputs(inputs, selected_category))
                    st.session_state.analysis_results = results
                    
                    st.success(f"✅ Analysis complete! Analyzed {len(results)} item(s).")
    
    with tab2:
        st.markdown(f"### Upload File with {selected_category}es")
        
        if selected_category == "IP Address":
            st.info("💡 Upload CSV, Excel, Word, or text files containing IP addresses. We'll automatically extract them.")
        else:
            st.info(f"💡 Upload CSV, Excel, Word, or text files containing {selected_category.lower()}s (one per line or in columns).")
        
        uploaded_file = st.file_uploader(
            "Choose a file",
            type=['csv', 'xlsx', 'xls', 'txt', 'docx'],
            label_visibility="collapsed"
        )
        
        if uploaded_file is not None:
            try:
                # Read file content
                file_content = uploaded_file.read()
                
                # Parse file
                if selected_category == "IP Address":
                    result = FileParser.parse_file(uploaded_file.name, file_content)
                    extracted_items = result["all_ips"][:50]
                    
                    st.success(f"✅ Found {result['total']} IPs (IPv4: {result['ipv4_count']}, IPv6: {result['ipv6_count']})")
                    
                    if result["total"] > 50:
                        st.warning(f"⚠️ Limited to first 50 IPs")
                else:
                    # For other types, parse as simple text
                    import pandas as pd
                    from io import BytesIO
                    
                    if uploaded_file.name.endswith('.csv'):
                        df = pd.read_csv(BytesIO(file_content))
                        extracted_items = df.iloc[:, 0].astype(str).tolist()[:50]
                    elif uploaded_file.name.endswith(('.xlsx', '.xls')):
                        df = pd.read_excel(BytesIO(file_content))
                        extracted_items = df.iloc[:, 0].astype(str).tolist()[:50]
                    else:
                        content = file_content.decode('utf-8', errors='ignore')
                        extracted_items = [line.strip() for line in content.split('\n') if line.strip()][:50]
                    
                    st.success(f"✅ Found {len(extracted_items)} items")
                
                # Display preview
                with st.expander("📋 Preview Extracted Items"):
                    for item in extracted_items[:10]:
                        st.code(item)
                    if len(extracted_items) > 10:
                        st.caption(f"... and {len(extracted_items) - 10} more")
                
                # Analyze button
                if st.button("🔍 Analyze Uploaded Items", type="primary", use_container_width=True):
                    with st.spinner(f"Analyzing {len(extracted_items)} item(s)..."):
                        results = asyncio.run(analyze_inputs(extracted_items, selected_category))
                        st.session_state.analysis_results = results
                        
                        st.success(f"✅ Analysis complete! Analyzed {len(results)} item(s).")
                
            except Exception as e:
                st.error(f"Error processing file: {str(e)}")
    
    # Display results
    if st.session_state.analysis_results:
        st.markdown("---")
        st.header("📊 Analysis Results")
        
        # Export button
        col1, col2, col3 = st.columns([1, 1, 4])
        with col1:
            if st.button("🗑️ Clear Results"):
                st.session_state.analysis_results = []
                st.rerun()
        with col2:
            # Export as JSON
            results_json = json.dumps(st.session_state.analysis_results, indent=2)
            st.download_button(
                "📥 Export JSON",
                data=results_json,
                file_name=f"soc_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json"
            )
        
        display_results(st.session_state.analysis_results)

if __name__ == "__main__":
    main()
