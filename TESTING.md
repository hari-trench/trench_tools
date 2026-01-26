# Streamlit App Setup & Testing Guide

## Quick Start

### 1. Install Dependencies

```powershell
# Create virtual environment
python -m venv venv

# Activate virtual environment
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure API Keys

Edit `.streamlit\secrets.toml` and add your actual API keys:

```toml
[api_keys]
VIRUSTOTAL_API_KEY = "your_actual_virustotal_key"
ABUSEIPDB_API_KEY = "your_actual_abuseipdb_key"
IBM_XFORCE_API_KEY = "your_actual_ibm_key"
IBM_XFORCE_PASSWORD = "your_actual_ibm_password"
MXTOOLBOX_API_KEY = "your_actual_mxtoolbox_key"
ALIENVAULT_API_KEY = "your_actual_alienvault_key"
```

### 3. Run the App

```powershell
streamlit run app.py
```

The app will open at http://localhost:8501

---

## Testing Checklist

### ✅ **Test 1: IP Address Analysis**
1. Select "IP Address" category
2. Enter test IPs:
   ```
   8.8.8.8
   1.1.1.1
   2001:db8::1
   ```
3. Click "Analyze"
4. Verify results display

### ✅ **Test 2: File Upload**
1. Create test CSV file:
   ```csv
   IP Address
   8.8.8.8
   1.1.1.1
   192.168.1.1
   ```
2. Upload file
3. Verify IPs extracted
4. Click "Analyze Uploaded Items"

### ✅ **Test 3: File Hash Analysis**
1. Select "File Hash" category
2. Enter test hash: `44d88612fea8a8f36de82e1278abb02f`
3. Click "Analyze"
4. Verify results

### ✅ **Test 4: Domain Analysis**
1. Select "Domain" category
2. Enter: `google.com`
3. Click "Analyze"
4. Verify results

### ✅ **Test 5: URL Analysis**
1. Select "URL" category
2. Enter: `https://example.com`
3. Click "Analyze"
4. Verify results

### ✅ **Test 6: Rate Limits**
1. Check "Show Rate Limits" in sidebar
2. Verify rate limit dashboard displays
3. Click "Refresh Rate Limits"
4. Verify updates

### ✅ **Test 7: 50 IP Limit**
1. Paste 51 IPs
2. Verify error message
3. Verify button behavior

### ✅ **Test 8: Export Results**
1. After analysis, click "Export JSON"
2. Verify download works
3. Check JSON format

---

## Troubleshooting

### Issue: ModuleNotFoundError
**Solution:** Install dependencies: `pip install -r requirements.txt`

### Issue: API Key Not Found
**Solution:** Check `.streamlit\secrets.toml` exists and has correct keys

### Issue: Port Already in Use
**Solution:** Run with different port: `streamlit run app.py --server.port=8502`

---

## Next Steps After Testing

1. ✅ All tests pass? Great!
2. 📝 Commit to Git: `git add . && git commit -m "Streamlit conversion complete"`
3. 🚀 Deploy to Streamlit Cloud (see STREAMLIT_DEPLOYMENT.md)
4. 🗑️ Archive old frontend/backend directories
