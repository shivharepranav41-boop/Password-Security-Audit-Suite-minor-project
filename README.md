# PromptShield — AI Prompt Injection Firewall

A deployable college minor-project prototype built with Python, FastAPI, SQLite, HTML, CSS and JavaScript.

## Features
- Rule-based prompt injection and jailbreak scanner
- 0–100 risk score and Safe / Suspicious / Malicious classification
- Allow / Warn / Block policy engine and Monitor mode
- Output scanner for demo Indian PII patterns (Aadhaar, PAN, phone, email, card-like numbers, API-key-like strings)
- Dashboard statistics, scan logs, Attack Lab and CSV report export
- Responsive dark cybersecurity dashboard

## Run locally
```bash
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload
```
Open http://127.0.0.1:8000

## Deploy on Render
1. Upload the contents of this folder to a GitHub repository.
2. In Render, choose **New → Blueprint** and connect the repository, or create a Python Web Service.
3. Build command: `pip install -r requirements.txt`
4. Start command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
5. Deploy. Check `/api/health`.

## Important project scope
This is a transparent, rule-based academic prototype. It does not connect to an external LLM and does not claim production-grade detection or ML accuracy. SQLite data on Render's free ephemeral filesystem may reset after redeploy/restart. For the 7th-semester major project, add persistent PostgreSQL, a trained classifier, indirect document scanning, authentication, alerts and automated evaluation metrics.

## API
- `GET /api/health`
- `POST /api/scan`
- `POST /api/output-scan`
- `GET /api/stats`
- `GET /api/logs`
- `GET /api/policy`, `PUT /api/policy`
- `POST /api/attack-lab`
- `GET /api/reports.csv`
- Interactive API docs: `/docs`
