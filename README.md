# Trench SOC Tools

Multi-platform threat intelligence analysis tool for SOC teams to check IPs, hashes, domains, and URLs across multiple threat intelligence platforms simultaneously.

## Features

- 🔍 **Multi-Platform Analysis**: Check threats across 15+ platforms including VirusTotal, AbuseIPDB, IBM XForce, Shodan, and more
- 📊 **Rate Limit Tracking**: Monitor API usage and remaining quotas in real-time
- 📁 **Bulk Analysis**: Upload CSV, Excel, or Word documents to analyze up to 50 IPs at once
- ✅ **IP Validation**: Supports both IPv4 and IPv6 formats with automatic validation
- 🎨 **Dark Theme UI**: Professional SOC-friendly interface
- ⚡ **Async Processing**: Fast concurrent API calls for quick results

## Supported Platforms

### IP Address Analysis (8 platforms)
- VirusTotal, AbuseIPDB, IBM XForce, Cisco Talos, IP Void, MXToolbox, AlienVault OTX, Shodan

### File Hash Analysis (3 platforms)
- VirusTotal, Hybrid Analysis, FileScan.IO

### Domain Analysis (4 platforms)
- VirusTotal, MXToolbox, Cisco Talos, URLVoid

### URL Analysis (4 platforms)
- VirusTotal, URLVoid, Browserling Sandbox, URLScan.io

## Prerequisites

- **Python 3.10+** (for backend)
- **Node.js 16+** (for frontend)
- **Git** (for cloning the repository)

## Installation

### 1. Clone the Repository
```bash
git clone <repository-url>
cd soc_tools
```

### 2. Backend Setup

```powershell
# Navigate to backend directory
cd backend

# Create virtual environment
python -m venv venv

# Activate virtual environment
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Configure API keys
Copy-Item .env.example .env
# Edit .env file and add your API keys
```

### 3. Frontend Setup

```powershell
# Navigate to frontend directory (from project root)
cd frontend

# Install dependencies
npm install
```

## Configuration

Edit `backend/.env` file and add your API keys:

```env
# Required for full functionality
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here
IBM_XFORCE_API_KEY=your_key_here
IBM_XFORCE_PASSWORD=your_password_here
SHODAN_API_KEY=your_key_here
ALIENVAULT_OTX_API_KEY=your_key_here
URLSCAN_API_KEY=your_key_here
HYBRID_ANALYSIS_API_KEY=your_key_here

# Optional (some platforms work without API keys)
CISCO_TALOS_API_KEY=your_key_here
```

## Running the Application

### Option 1: Manual Start (Two Terminals)

#### Terminal 1 - Backend Server
```powershell
cd backend
.\venv\Scripts\Activate.ps1
python app.py
```
Backend will run on: `http://localhost:8000`

#### Terminal 2 - Frontend Development Server
```powershell
cd frontend
npm start
```
Frontend will run on: `http://localhost:3000`

### Option 2: Using Start-Process (Separate Windows)

```powershell
# Start Backend (from project root)
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd 'd:\trench\soc_tools\backend'; .\venv\Scripts\Activate.ps1; python app.py"

# Start Frontend (from project root)
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd 'd:\trench\soc_tools\frontend'; npm start"
```

## Stopping the Application

### If Started Manually
1. Go to each terminal window
2. Press `Ctrl+C` to stop the server
3. Type `deactivate` in backend terminal to exit virtual environment (optional)

### If Started with Start-Process
1. Close the PowerShell windows running the servers
2. Or press `Ctrl+C` in each window

### Force Stop (if servers don't respond)

```powershell
# Stop backend (Python/Uvicorn)
Get-Process | Where-Object {$_.Name -eq "python"} | Stop-Process -Force

# Stop frontend (Node/React)
Get-Process | Where-Object {$_.Name -eq "node"} | Stop-Process -Force
```

## Usage

1. **Start both servers** (backend and frontend)
2. **Open browser** to `http://localhost:3000`
3. **Select category**: IP Address, Hash, Domain, or URL
4. **Choose input method**:
   - Manual Entry: Type or paste data
   - Upload File: Drag and drop CSV/Excel/Word documents
5. **Analyze**: Click the analyze button
6. **View Results**: See threat analysis from all platforms

### File Upload Formats

#### CSV Format
```csv
ip
1.1.1.1
8.8.8.8
```

#### Excel Format
- Column header: `ip`, `IP`, or `IP Address`
- One IP per row

#### Word Document
- Any text format
- IPs will be automatically extracted

## API Rate Limits

Monitor your API usage on:
- **Home page**: "Configured Tools" section shows all platform quotas
- **Analysis page**: Click "Show Rate Limits" button
- **Results**: Each platform card displays remaining quota

### Default Limits (Per Platform)
- VirusTotal: 500/day
- AbuseIPDB: 1000/day  
- IBM XForce: 5000/month
- Shodan: 100/month
- AlienVault OTX: 10000/day
- URLScan.io: 1000/day
- Hybrid Analysis: 200/day

## Tech Stack

### Backend
- FastAPI
- Python 3.10+
- aiohttp (async HTTP)
- pandas (file parsing)
- SQLAlchemy (rate limiting)

### Frontend
- React 18
- React Router
- Tailwind CSS
- Axios
- Recharts
- React Dropzone

## Project Structure

```
soc_tools/
├── backend/
│   ├── app.py                 # FastAPI server
│   ├── config.py              # Configuration
│   ├── analyzers/             # Platform analyzers
│   ├── utils/                 # Utilities (IP extraction, file parsing)
│   ├── database/              # Rate limit tracking
│   └── requirements.txt       # Python dependencies
├── frontend/
│   ├── src/
│   │   ├── components/        # React components
│   │   ├── services/          # API service
│   │   └── App.js            # Main app
│   ├── public/
│   └── package.json          # Node dependencies
└── README.md
```

## Troubleshooting

### Backend won't start
- Check if port 8000 is already in use: `Get-NetTCPConnection -LocalPort 8000`
- Ensure virtual environment is activated
- Verify all dependencies are installed: `pip list`

### Frontend won't compile
- Delete `node_modules` and reinstall: `Remove-Item -Recurse node_modules; npm install`
- Clear npm cache: `npm cache clean --force`
- Check Node.js version: `node -v` (should be 16+)

### API calls failing
- Verify API keys in `backend/.env`
- Check if backend is running on port 8000
- Check browser console for CORS errors

### File upload not working
- Ensure file is in supported format (CSV, XLSX, DOCX, TXT)
- Check file contains valid IPs
- Maximum 50 IPs per upload

## Development

### Backend Development
```powershell
cd backend
.\venv\Scripts\Activate.ps1
uvicorn app:app --reload --host 0.0.0.0 --port 8000
```

### Frontend Development
```powershell
cd frontend
npm start
```

### Adding New Platforms

1. Create analyzer in `backend/analyzers/`
2. Add to appropriate category file
3. Update rate limits in `backend/utils/rate_limiter.py`
4. Update platform names in `frontend/src/components/ResultCard.jsx`

## License

[Add your license here]

## Support

For issues or questions, please open an issue on the repository.
