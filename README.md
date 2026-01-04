# Google OAuth 2.0 SSO with Flask

## Setup Instructions

1. Install Python 3.8+
2. Create virtual environment: `python -m venv venv`
3. Activate: `venv\Scripts\activate`
4. Install: `pip install -r requirements.txt`
5. Copy `.env.example` to `.env` and add your Google credentials
6. Run: `python app.py`
7. Visit: http://localhost:5000

## Google OAuth Setup
- Go to console.cloud.google.com
- Create OAuth 2.0 Client ID
- Add redirect URI: http://localhost:5000/auth/callback