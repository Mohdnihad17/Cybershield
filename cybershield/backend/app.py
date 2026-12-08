"""CyberShield backend. Run with:  python app.py   then open http://127.0.0.1:5000
It serves the frontend too, so one command runs the whole app."""
import os
from urllib.parse import urlparse
try:                                  # optional: loads keys from backend/.env
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
import db
from analyzers import message, password, url as url_check, website

FRONTEND = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'frontend')
ORIGINS = os.environ.get('ALLOWED_ORIGINS', 'http://localhost:8000,http://127.0.0.1:8000').split(',')

def check_message(v):
    if len(v.strip()) < 10: raise ValueError('Message is too short to analyze.')
    if len(v) > 5000: raise ValueError('Message is over 5,000 characters.')

def check_url(v):
    p = urlparse(v.strip())
    if p.scheme not in ('http', 'https') or not p.hostname or len(v) > 2048:
        raise ValueError('Enter a full http:// or https:// URL.')

def check_website(v):
    if not v.strip() or len(v) > 2048: raise ValueError('Enter a domain or URL.')

def check_password(v):
    if not v or len(v) > 256: raise ValueError('Enter a password (up to 256 characters).')

# type -> (JSON field, validator, analyzer)
ROUTES = {'message': ('text', check_message, message.analyze), 'url': ('url', check_url, url_check.analyze),
          'website': ('target', check_website, website.analyze), 'password': ('password', check_password, password.analyze)}

def error(msg, code=400):
    return jsonify(error=msg), code

def create_app():
    app = Flask(__name__, static_folder=FRONTEND, static_url_path='')
    CORS(app, origins=ORIGINS)
    db.init()

    @app.get('/')
    def home():
        return send_from_directory(FRONTEND, 'index.html')

    @app.get('/api/health')
    def health():
        return jsonify(status='ok')

    @app.post('/api/analyze/<kind>')
    def analyze(kind):
        if kind not in ROUTES: return error('Unknown scan type.', 404)
        field, check, fn = ROUTES[kind]
        value = (request.get_json(silent=True) or {}).get(field)
        if not isinstance(value, str): return error(f'"{field}" is required.')
        try:
            check(value)
            result = fn(value if kind == 'password' else value.strip()).build()
        except ValueError as e:
            return error(str(e))
        db.save(result)   # result only; the password itself is never saved
        return jsonify(result)

    @app.get('/api/history')
    def history():
        return jsonify(items=db.history(min(request.args.get('limit', 100, type=int), 500)))

    @app.get('/api/stats')
    def stats():
        return jsonify(db.stats())

    @app.errorhandler(Exception)
    def handle(e):
        if isinstance(e, HTTPException): return error(e.description, e.code)
        app.logger.exception('Unhandled error')
        return error('Something went wrong on the server.', 500)
    return app

if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5000, debug=True)
