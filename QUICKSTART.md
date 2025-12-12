# Quick Start Guide

## 1. Backend Setup (5 minutes)

```powershell
# Navigate to backend
cd d:\trench\soc_tools\backend

# Create virtual environment
python -m venv venv

# Activate virtual environment
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Setup API keys
copy .env.example .env
notepad .env  # Add your API keys here

# Run backend
python app.py
```

Backend will run at: http://localhost:8000

## 2. Frontend Setup (5 minutes)

Open a NEW PowerShell terminal:

```powershell
# Navigate to frontend
cd d:\trench\soc_tools\frontend

# Install dependencies
npm install

# Start frontend
npm start
```

Frontend will open at: http://localhost:3000

## 3. Test the Application

1. Open http://localhost:3000 in your browser
2. Click on "IP Address" category
3. Enter a test IP: `8.8.8.8`
4. Click "Analyze Now"
5. View results from all platforms!

## API Keys

Get free API keys from:

- VirusTotal: https://www.virustotal.com/gui/my-apikey (Required)
- AbuseIPDB: https://www.abuseipdb.com/api (Required)
- Shodan: https://account.shodan.io/ (Optional)
- AlienVault: https://otx.alienvault.com/api (Optional)

Add these to `backend/.env` file.

## Next Steps

- Add your API keys for full functionality
- Test with different input types (IP, Hash, Domain, URL)
- Customize the theme in `frontend/tailwind.config.js`
- Deploy to production (see README.md)

Enjoy! 🚀
