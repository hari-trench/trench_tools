# 🚀 Streamlit Deployment Guide

Complete guide for deploying Trench SOC Tools on various platforms.

---

## 📋 Pre-Deployment Checklist

Before deploying, ensure you have:

- [ ] All API keys obtained and documented
- [ ] Tested application locally
- [ ] Code committed to Git repository
- [ ] `.streamlit/secrets.toml` in `.gitignore`
- [ ] All dependencies in `requirements.txt`

---

## 🏠 Local Development

### **Setup & Run Locally**

```powershell
# 1. Navigate to project directory
cd d:\trench\soc_tools

# 2. Create virtual environment
python -m venv venv

# 3. Activate virtual environment
.\venv\Scripts\Activate.ps1

# 4. Install dependencies
pip install -r requirements.txt

# 5. Set up secrets
Copy-Item .streamlit\secrets.toml.example .streamlit\secrets.toml
# Edit .streamlit\secrets.toml and add your API keys

# 6. Run Streamlit app
streamlit run app.py
```

The app will open automatically at `http://localhost:8501`

### **Development Tips:**

- **Auto-reload:** Streamlit watches for file changes and auto-reloads
- **Debug mode:** Set `STREAMLIT_SERVER_ENABLE_CORS=false` for debugging
- **Clear cache:** Press 'C' in the running app or use `st.cache_data.clear()`

---

## ☁️ Option 1: Streamlit Cloud (RECOMMENDED)

**Best for:** Quick deployment, free tier, easiest setup

### **Step-by-Step Deployment:**

#### **1. Prepare GitHub Repository**

```powershell
# Initialize git (if not already)
git init
git add .
git commit -m "Streamlit conversion complete"

# Push to GitHub
git remote add origin https://github.com/YOUR_USERNAME/soc_tools.git
git branch -M main
git push -u origin main
```

#### **2. Deploy to Streamlit Cloud**

1. Go to [share.streamlit.io](https://share.streamlit.io)
2. Sign in with GitHub
3. Click "New app"
4. Select your repository: `YOUR_USERNAME/soc_tools`
5. Set main file path: `app.py`
6. Click "Deploy"

#### **3. Configure Secrets**

1. In Streamlit Cloud dashboard, click your app
2. Go to **Settings** → **Secrets**
3. Paste your API keys in TOML format:

```toml
[api_keys]
VIRUSTOTAL_API_KEY = "your_actual_key_here"
ABUSEIPDB_API_KEY = "your_actual_key_here"
IBM_XFORCE_API_KEY = "your_actual_key_here"
IBM_XFORCE_PASSWORD = "your_actual_password_here"
MXTOOLBOX_API_KEY = "your_actual_key_here"
ALIENVAULT_API_KEY = "your_actual_key_here"
SHODAN_API_KEY = ""
HYBRID_ANALYSIS_API_KEY = ""
URLSCAN_API_KEY = ""
PROXYCHECK_API_KEY = ""
```

4. Click "Save"
5. App will automatically restart

#### **4. Access Your App**

Your app will be available at: `https://YOUR_APP_NAME.streamlit.app`

### **Streamlit Cloud Features:**

- ✅ **Free Tier:** 1GB RAM, 1 CPU core
- ✅ **Auto-deploy:** Push to GitHub = auto-update
- ✅ **HTTPS:** Secure by default
- ✅ **Custom domain:** Available on paid tiers
- ✅ **App hibernation:** Sleeps after 7 days inactivity (wakes instantly)

### **Limits on Free Tier:**

- 1 private app OR 3 public apps
- Community support only
- Shared resources

### **Upgrading:**

- **Starter:** $20/month (3 private apps, more resources)
- **Team:** $250/month (unlimited apps, team features)

---

## 🟣 Option 2: Heroku Deployment

**Best for:** More control, better for production

### **Prerequisites:**

- Heroku account ([signup.heroku.com](https://signup.heroku.com))
- Heroku CLI installed

### **Deployment Steps:**

#### **1. Create Required Files**

Create `Procfile`:
```
web: streamlit run app.py --server.port=$PORT --server.address=0.0.0.0
```

Create `setup.sh`:
```bash
mkdir -p ~/.streamlit/

echo "\
[general]\n\
email = \"your-email@example.com\"\n\
" > ~/.streamlit/credentials.toml

echo "\
[server]\n\
headless = true\n\
enableCORS=false\n\
port = $PORT\n\
" > ~/.streamlit/config.toml
```

#### **2. Deploy to Heroku**

```powershell
# Login to Heroku
heroku login

# Create Heroku app
heroku create soc-tools-app

# Set environment variables (API keys)
heroku config:set VIRUSTOTAL_API_KEY=your_key_here
heroku config:set ABUSEIPDB_API_KEY=your_key_here
heroku config:set IBM_XFORCE_API_KEY=your_key_here
heroku config:set IBM_XFORCE_PASSWORD=your_password_here
heroku config:set MXTOOLBOX_API_KEY=your_key_here
heroku config:set ALIENVAULT_API_KEY=your_key_here
# ... add all API keys

# Deploy
git push heroku main

# Open app
heroku open
```

### **Cost:**

- **Eco Dynos:** $7/month (sleeps after 30 min inactivity)
- **Basic:** $7/month (never sleeps)
- **Standard:** $25-50/month (more resources)

### **Heroku vs Streamlit Cloud:**

| Feature | Heroku | Streamlit Cloud |
|---------|--------|-----------------|
| Setup | Complex | Simple |
| Cost | $7/mo minimum | Free tier available |
| Control | High | Medium |
| Auto-deploy | Manual setup | Built-in |

---

## 🐳 Option 3: Docker Deployment

**Best for:** Enterprise, self-hosted, full control

### **1. Create Dockerfile**

```dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Expose Streamlit port
EXPOSE 8501

# Health check
HEALTHCHECK CMD curl --fail http://localhost:8501/_stcore/health

# Run app
ENTRYPOINT ["streamlit", "run", "app.py", "--server.port=8501", "--server.address=0.0.0.0"]
```

### **2. Create docker-compose.yml**

```yaml
version: '3.8'

services:
  soc-tools:
    build: .
    ports:
      - "8501:8501"
    environment:
      - VIRUSTOTAL_API_KEY=${VIRUSTOTAL_API_KEY}
      - ABUSEIPDB_API_KEY=${ABUSEIPDB_API_KEY}
      - IBM_XFORCE_API_KEY=${IBM_XFORCE_API_KEY}
      - IBM_XFORCE_PASSWORD=${IBM_XFORCE_PASSWORD}
      - MXTOOLBOX_API_KEY=${MXTOOLBOX_API_KEY}
      - ALIENVAULT_API_KEY=${ALIENVAULT_API_KEY}
    volumes:
      - ./database:/app/database
    restart: unless-stopped
```

### **3. Build and Run**

```powershell
# Build image
docker build -t soc-tools:latest .

# Run container
docker run -p 8501:8501 --env-file .env soc-tools:latest

# Or use docker-compose
docker-compose up -d
```

### **Deploy to Cloud Providers:**

#### **AWS ECS:**
```powershell
# Push to ECR
aws ecr create-repository --repository-name soc-tools
docker tag soc-tools:latest YOUR_AWS_ID.dkr.ecr.us-east-1.amazonaws.com/soc-tools
docker push YOUR_AWS_ID.dkr.ecr.us-east-1.amazonaws.com/soc-tools
```

#### **Google Cloud Run:**
```powershell
# Deploy to Cloud Run
gcloud run deploy soc-tools --image gcr.io/YOUR_PROJECT/soc-tools --platform managed
```

#### **Azure Container Instances:**
```powershell
# Deploy to Azure
az container create --resource-group myResourceGroup --name soc-tools --image YOUR_REGISTRY/soc-tools --ports 8501
```

---

## 🏢 Option 4: Internal/VPN Deployment

**Best for:** Internal SOC team use only

### **Simple Server Setup:**

```powershell
# On server/VM with Python installed
cd /path/to/soc_tools

# Install dependencies
pip install -r requirements.txt

# Set up secrets
cp .streamlit/secrets.toml.example .streamlit/secrets.toml
# Edit secrets.toml with API keys

# Run on specific port
streamlit run app.py --server.port=8501 --server.address=0.0.0.0

# Or use nohup for background
nohup streamlit run app.py --server.port=8501 --server.address=0.0.0.0 > streamlit.log 2>&1 &
```

### **With Nginx Reverse Proxy:**

```nginx
server {
    listen 80;
    server_name soc-tools.yourcompany.com;

    location / {
        proxy_pass http://localhost:8501;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### **As Windows Service:**

Use `nssm` (Non-Sucking Service Manager):

```powershell
# Install NSSM
choco install nssm

# Create service
nssm install SOCTools "C:\Python311\Scripts\streamlit.exe" "run app.py --server.port=8501"
nssm set SOCTools AppDirectory "D:\trench\soc_tools"
nssm start SOCTools
```

---

## 🔒 Security Best Practices

### **API Key Management:**

1. **Never commit secrets to Git**
   - Always use `.streamlit/secrets.toml` or environment variables
   - Ensure `.streamlit/secrets.toml` is in `.gitignore`

2. **Rotate keys regularly**
   - Set calendar reminders
   - Update keys every 90 days

3. **Use least privilege**
   - Only grant necessary API permissions
   - Use read-only keys when possible

### **Network Security:**

1. **Use HTTPS** (Streamlit Cloud provides this automatically)
2. **Add authentication** (Streamlit Cloud supports this on paid tiers)
3. **Restrict access** via VPN for internal tools
4. **Enable rate limiting** on your deployment platform

### **Application Security:**

```python
# Add password protection (optional)
import streamlit as st

def check_password():
    """Returns `True` if the user had the correct password."""
    def password_entered():
        if st.session_state["password"] == st.secrets["password"]:
            st.session_state["password_correct"] = True
            del st.session_state["password"]
        else:
            st.session_state["password_correct"] = False

    if "password_correct" not in st.session_state:
        st.text_input("Password", type="password", on_change=password_entered, key="password")
        return False
    elif not st.session_state["password_correct"]:
        st.text_input("Password", type="password", on_change=password_entered, key="password")
        st.error("😕 Password incorrect")
        return False
    else:
        return True

# In app.py
if check_password():
    main()  # Run your main app
```

---

## 📊 Monitoring & Maintenance

### **Streamlit Cloud:**
- Built-in logs and metrics in dashboard
- Email notifications for errors
- Resource usage tracking

### **Heroku:**
```powershell
# View logs
heroku logs --tail

# Monitor resources
heroku ps

# Restart app
heroku restart
```

### **Docker:**
```powershell
# View logs
docker logs -f soc-tools

# Monitor resources
docker stats

# Restart container
docker restart soc-tools
```

---

## 🆘 Troubleshooting

### **Common Issues:**

#### **1. App won't start**
```
Error: ModuleNotFoundError: No module named 'streamlit'
```
**Solution:** Install dependencies: `pip install -r requirements.txt`

#### **2. API keys not working**
```
Error: API key not configured
```
**Solution:** Check `.streamlit/secrets.toml` or environment variables

#### **3. Rate limit errors**
```
Error: Rate limit exceeded
```
**Solution:** Check rate_limits.json, wait for reset, or upgrade API tier

#### **4. Memory issues on Streamlit Cloud**
```
Error: Memory limit exceeded
```
**Solution:** 
- Reduce concurrent analyses
- Clear session state more frequently
- Upgrade to paid tier

---

## 📞 Support

### **Getting Help:**

1. **Streamlit Docs:** [docs.streamlit.io](https://docs.streamlit.io)
2. **Community Forum:** [discuss.streamlit.io](https://discuss.streamlit.io)
3. **GitHub Issues:** For app-specific problems

### **Quick Links:**

- [Streamlit Cloud Status](https://streamlitstatus.com/)
- [Streamlit Cheat Sheet](https://docs.streamlit.io/library/cheatsheet)
- [API Configuration Guide](API_CONFIGURATION.md)

---

## 🎉 You're Ready to Deploy!

Choose your deployment method and follow the steps above. For most users, we recommend **Streamlit Cloud** for its simplicity and free tier.

Good luck! 🚀
