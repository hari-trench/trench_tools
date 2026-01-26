# 🛡️ Trench SOC Tools - Streamlit Edition

**Multi-platform threat intelligence analysis tool for SOC teams**

Analyze IPs, file hashes, domains, and URLs across 15+ threat intelligence platforms simultaneously with a single, unified Python application.

---

## ✨ Features

- 🔍 **4 Analysis Types:** IP addresses, file hashes, domains, URLs
- 🌐 **15+ Platforms:** VirusTotal, AbuseIPDB, IBM X-Force, Shodan, and more
- 📁 **Bulk Analysis:** Upload CSV, Excel, or Word files (up to 50 items)
- 📊 **Rate Limit Tracking:** Real-time monitoring of API quotas
- 🎯 **Consensus Engine:** Aggregate results for threat assessment
- 🌙 **Dark Theme:** SOC-friendly interface
- 🚀 **Easy Deployment:** One-click deploy to Streamlit Cloud

---

## 🚀 Quick Start

### **Option 1: Run Locally**

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure API keys
copy .streamlit\secrets.toml.example .streamlit\secrets.toml
# Edit .streamlit\secrets.toml with your API keys

# 3. Run the app
streamlit run app.py
```

Opens at `http://localhost:8501` 🎉

### **Option 2: Deploy to Streamlit Cloud**

1. Push code to GitHub
2. Go to [share.streamlit.io](https://share.streamlit.io)
3. Connect your repository
4. Add API keys in Settings → Secrets
5. Deploy!

See [STREAMLIT_DEPLOYMENT.md](STREAMLIT_DEPLOYMENT.md) for detailed instructions.

---

## 📋 Prerequisites

- **Python 3.10+**
- **API Keys** (get free keys from threat intel platforms)
- **Git** (for deployment)

---

## 🔑 API Keys

Get free API keys from:

- [VirusTotal](https://www.virustotal.com/gui/my-apikey) - Required
- [AbuseIPDB](https://www.abuseipdb.com/account/api) - Required
- [IBM X-Force](https://www.ibm.com/security/xforce) - Required
- [MXToolbox](https://mxtoolbox.com/user/api/) - Required
- [AlienVault OTX](https://otx.alienvault.com/api) - Required
- [Shodan](https://account.shodan.io/) - Optional
- [Hybrid Analysis](https://www.hybrid-analysis.com/apikeys/info) - Optional
- [URLScan.io](https://urlscan.io/user/profile) - Optional

See [API_CONFIGURATION.md](API_CONFIGURATION.md) for detailed setup.

---

## 📁 Project Structure

```
soc_tools/
├── app.py                    # Main Streamlit application
├── requirements.txt          # Python dependencies
├── config.py                 # API configuration
│
├── .streamlit/
│   ├── config.toml          # Theme and settings
│   └── secrets.toml.example # API keys template
│
├── analyzers/               # Platform analyzers
│   ├── ip_analyzers.py     # IP analysis (8 platforms)
│   ├── hash_analyzers.py   # Hash analysis (3 platforms)
│   ├── domain_analyzers.py # Domain analysis (4 platforms)
│   └── url_analyzers.py    # URL analysis (4 platforms)
│
├── utils/                   # Utilities
│   ├── file_parser.py      # CSV/Excel/Word parsing
│   ├── ip_extractor.py     # IP validation & extraction
│   └── rate_limiter.py     # API rate limiting
│
└── database/
    └── rate_limits.json    # Rate limit tracking
```

---

## 📖 Documentation

- **[STREAMLIT_DEPLOYMENT.md](STREAMLIT_DEPLOYMENT.md)** - Deployment guide (Streamlit Cloud, Heroku, Docker)
- **[API_CONFIGURATION.md](API_CONFIGURATION.md)** - API key setup and management
- **[TESTING.md](TESTING.md)** - Testing checklist
- **[STREAMLIT_CONVERSION_PLAN.md](STREAMLIT_CONVERSION_PLAN.md)** - Migration documentation

---

## 🎯 Usage

### **1. Select Analysis Type**
Choose from sidebar: IP Address, File Hash, Domain, or URL

### **2. Input Method**
- **Manual:** Paste items (one per line, max 50)
- **File Upload:** CSV, Excel, Word, or TXT files

### **3. Analyze**
Click "Analyze" button and wait for results

### **4. Review Results**
- View consensus (Clean/Suspicious/Malicious)
- Expand for detailed platform results
- Export as JSON

### **5. Monitor Rate Limits**
Check sidebar for API quota usage

---

## 🎨 Screenshots

### Main Interface
![Main Interface](https://via.placeholder.com/800x400?text=Dark+SOC+Theme+Interface)

### Results Dashboard
![Results](https://via.placeholder.com/800x400?text=Analysis+Results+Dashboard)

### Rate Limit Monitoring
![Rate Limits](https://via.placeholder.com/400x600?text=Rate+Limit+Tracking)

---

## 🔧 Configuration

### **Theme Customization**
Edit `.streamlit/config.toml`:

```toml
[theme]
primaryColor = "#3b82f6"
backgroundColor = "#0f172a"
secondaryBackgroundColor = "#1e293b"
textColor = "#f1f5f9"
```

### **API Key Management**
Edit `.streamlit/secrets.toml`:

```toml
[api_keys]
VIRUSTOTAL_API_KEY = "your_key_here"
ABUSEIPDB_API_KEY = "your_key_here"
# ... more keys
```

---

## 🌟 Why Streamlit?

### **Before (React + FastAPI):**
- 2 separate codebases (Frontend + Backend)
- ~2500 lines of code
- Complex deployment
- Node.js + Python stack

### **After (Streamlit):**
- 1 unified Python app
- ~700 lines of code (70% reduction!)
- One-click deployment
- Python-only stack

### **Benefits:**
- ✅ **Faster development** - Build features in hours, not days
- ✅ **Easier deployment** - No build process, instant updates
- ✅ **Simpler maintenance** - One codebase, one language
- ✅ **Lower cost** - Free tier available
- ✅ **Better for SOC teams** - Focus on analysis, not infrastructure

---

## 🚨 Rate Limits

The app tracks API usage to prevent quota exhaustion:

| Platform | Free Tier Limit |
|----------|----------------|
| VirusTotal | 500/day |
| AbuseIPDB | 1,000/day |
| IBM X-Force | 5,000/month |
| MXToolbox | 1,000/day |
| AlienVault OTX | 600/min |

View real-time usage in the sidebar dashboard.

---

## 🔒 Security

- ✅ API keys stored securely (never in code)
- ✅ `.streamlit/secrets.toml` gitignored
- ✅ HTTPS on Streamlit Cloud
- ✅ Optional password protection available
- ✅ Rate limiting to prevent abuse

---

## 🆘 Troubleshooting

### **App won't start**
```powershell
# Reinstall dependencies
pip install -r requirements.txt --upgrade
```

### **API errors**
Check `.streamlit/secrets.toml` has correct keys

### **Rate limit exceeded**
Wait for quota reset or upgrade API tier

See [TESTING.md](TESTING.md) for more troubleshooting.

---

## 📊 Supported Platforms

### **IP Analysis (8 platforms)**
- VirusTotal, AbuseIPDB, IBM X-Force, MXToolbox, AlienVault OTX, Shodan, ProxyCheck, Cisco Talos

### **Hash Analysis (3 platforms)**
- VirusTotal, Hybrid Analysis, FileScan.IO

### **Domain Analysis (4 platforms)**
- VirusTotal, MXToolbox, Cisco Talos, URLVoid

### **URL Analysis (4 platforms)**
- VirusTotal, URLVoid, Browserling, URLScan.io

---

## 🤝 Contributing

Contributions welcome! To add a new platform:

1. Add analyzer method in appropriate file (`analyzers/`)
2. Add API key to `config.py`
3. Update rate limits
4. Test thoroughly

---

## 📜 License

MIT License - Use freely for SOC operations

---

## 🙏 Credits

Built for SOC analysts who need fast, reliable threat intelligence.

**Powered by:**
- [Streamlit](https://streamlit.io) - UI framework
- [aiohttp](https://docs.aiohttp.org) - Async HTTP
- 15+ threat intelligence platforms

---

## 📞 Support

- 📖 **Docs:** Check the documentation files
- 💬 **Issues:** Open GitHub issue
- 🌐 **Streamlit:** [docs.streamlit.io](https://docs.streamlit.io)

---

## 🎉 Ready to Deploy?

See [STREAMLIT_DEPLOYMENT.md](STREAMLIT_DEPLOYMENT.md) for deployment instructions!

**Quick Deploy:**
```powershell
streamlit run app.py
```

Or deploy to cloud in 5 minutes: [share.streamlit.io](https://share.streamlit.io) 🚀
