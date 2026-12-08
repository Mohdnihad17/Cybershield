# CyberShield backend (Flask)
    cd backend
    python -m venv venv && source venv/bin/activate     # Windows: venv\Scripts\activate
    pip install -r requirements.txt
    python app.py                                        # http://127.0.0.1:5000
Optional: `set GOOGLE_SAFE_BROWSING_KEY=...` (Windows) or `export ...` for the website reputation check.
Frontend must run on http://localhost:8000 (change with ALLOWED_ORIGINS).
