# Running Without Docker

## Quick Start (Windows)

**Option 1: Single command (opens 3 windows)**
```cmd
start.bat
```

**Option 2: Python script (single terminal, sequential)**
```cmd
python start_local.py
```

**Option 3: Manual (full control - 3 terminals)**

### Terminal 1: Target App (port 5000)
```cmd
cd D:\NSSProject\target_app
pip install -r requirements.txt
python app.py
```

### Terminal 2: Proxy Gateway (port 8080)
```cmd
cd D:\NSSProject\proxy_gateway
pip install -r requirements.txt
set TARGET_URL=http://localhost:5000
set POLICY_FILE=D:\NSSProject\proxy_gateway\config\policies.json
set LOG_FILE=D:\NSSProject\proxy_gateway\logs\security_events.json
python main.py
```

### Terminal 3: Auditor UI (port 8501)
```cmd
cd D:\NSSProject\auditor_ui
pip install -r requirements.txt
set PROXY_URL=http://localhost:8080
set TARGET_URL=http://localhost:5000
python -m streamlit run dashboard.py --server.port=8501 --server.address=0.0.0.0 --server.headless=true
```

---

## Quick Start (Linux/macOS)

```bash
# Terminal 1
cd target_app && pip install -r requirements.txt && python app.py

# Terminal 2
cd proxy_gateway && pip install -r requirements.txt
export TARGET_URL=http://localhost:5000
export POLICY_FILE=./config/policies.json
export LOG_FILE=./logs/security_events.json
mkdir -p logs
python main.py

# Terminal 3
cd auditor_ui && pip install -r requirements.txt
export PROXY_URL=http://localhost:8080
export TARGET_URL=http://localhost:5000
python -m streamlit run dashboard.py --server.port=8501 --server.address=0.0.0.0 --server.headless=true
```

---

## Verify Services

| Service | URL | Health Check |
|---------|-----|--------------|
| Target App | http://localhost:5000 | http://localhost:5000/health |
| Proxy Gateway | http://localhost:8080 | http://localhost:8080/health |
| Auditor UI | http://localhost:8501 | http://localhost:8501/_stcore/health |

---

## Test the Exploits

```bash
# Test all exploits in passthrough mode (should all succeed)
cd D:\NSSProject\target_app\scripts
python exploit_suite.py --target http://localhost:8080

# Test with student mode (should all be blocked)
# 1. In Auditor UI (http://localhost:8501), select "Student" mode and click "Apply Mode"
# 2. Re-run exploit suite
python exploit_suite.py --target http://localhost:8080
```

---

## Run Integration Tests

```bash
cd D:\NSSProject
pip install -r tests/requirements.txt
pytest tests/integration/ -v
```

---

## Troubleshooting

### Port already in use
```cmd
# Windows - find and kill process on port
netstat -ano | findstr :5000
taskkill /PID <PID> /F

# Or change ports in:
# - target_app/app.py (port 5000)
# - proxy_gateway/main.py (port 8080)
# - auditor_ui/dashboard.py (port 8501)
```

### Module import errors
```cmd
# Make sure you're in the right directory when running
cd D:\NSSProject\target_app
python app.py  # NOT: python D:\NSSProject\target_app\app.py
```

### Proxy can't connect to target
- Ensure target_app is running on port 5000 first
- Check `TARGET_URL` environment variable in proxy_gateway
- Verify both use `localhost` (not `0.0.0.0` for inter-service communication)

### Streamlit not found
```cmd
pip install streamlit
```

---

## Service Dependencies

```
Target App (5000) ← [independent]
       ↑
Proxy Gateway (8080) ← needs Target App
       ↑
Auditor UI (8501) ← needs Proxy Gateway
```

**Start order matters:** Target App → Proxy Gateway → Auditor UI