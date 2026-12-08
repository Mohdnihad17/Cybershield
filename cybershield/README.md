# CyberShield – Personal Cyber Safety Platform
Flask backend + vanilla JS frontend. One command runs everything.

## Run
    cd backend
    python -m venv venv
    venv\Scripts\activate          (Mac/Linux: source venv/bin/activate)
    pip install -r requirements.txt
    python app.py
Open http://127.0.0.1:5000  (Flask serves the frontend and the API together).

### Optional keys (blocklist lookups)
Copy `backend/.env.example` to `backend/.env` and fill in:
- `URLHAUS_AUTH_KEY` - free key from the abuse.ch authentication portal
- `GOOGLE_SAFE_BROWSING_KEY` - free key from Google Cloud (Safe Browsing API)
OpenPhish needs no key. Missing keys show as "Not configured" on the results page; the app still works.

## Measure detection quality
    cd backend
    python -m tests.evaluate               # main labelled set
    python -m tests.evaluate holdout.csv   # held-out set (never tuned on)
    python -m unittest tests.test_phase1 -v
Add your own real messages to `tests/dataset.csv` (columns: kind, label, text) to get meaningful numbers.

## Folders
- frontend/  HTML, CSS, JS modules (all API calls in js/api.js, address in js/config.js)
- backend/   Flask app (app.py), SQLite storage (db.py), analyzers/ (message, url, website, password)

## Notes
- Detection is rule-based. A low score means no known red flags, not that something is safe.
- Passwords are never stored or logged.
- Website scans need internet access on the machine running the backend.
