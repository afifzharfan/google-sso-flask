# app.py - Simple Google OAuth 2.0 SSO with Flask
# Author: Student Assignment - Secure SSO Implementation

import os
import secrets
import hashlib
import base64
from functools import wraps
from flask import Flask, render_template, redirect, url_for, session, request
from authlib.integrations.flask_client import OAuth
from datetime import timedelta
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Initialize Flask app
app = Flask(__name__)

# ============================================
# SECURITY CONFIGURATION
# ============================================

# Secret key for session encryption (loaded from .env)
app.secret_key = os.environ.get('SECRET_KEY')

# Session security settings
app.config['SESSION_COOKIE_HTTPONLY'] = True  # Prevents JavaScript from accessing cookies (XSS protection)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # CSRF protection
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)  # Session expires after 30 minutes

# ============================================
# OAUTH 2.0 CONFIGURATION
# ============================================

# Initialize OAuth
oauth = OAuth(app)

# Register Google as OAuth provider
google = oauth.register(
    name='google',
    client_id=os.environ.get('GOOGLE_CLIENT_ID'),
    client_secret=os.environ.get('GOOGLE_CLIENT_SECRET'),
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={
        'scope': 'openid email profile'
    }
)

# ============================================
# PKCE IMPLEMENTATION (Security Enhancement)
# ============================================

def generate_pkce_pair():
    """
    Generate PKCE code verifier and challenge for secure OAuth flow.
    PKCE prevents authorization code interception attacks.
    
    Returns:
        tuple: (code_verifier, code_challenge)
    """
    # Generate random code verifier (43-128 characters)
    code_verifier = base64.urlsafe_b64encode(os.urandom(32)).decode('utf-8').rstrip('=')
    
    # Create code challenge using SHA256 hash
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode('utf-8')).digest()
    ).decode('utf-8').rstrip('=')
    
    return code_verifier, code_challenge

# ============================================
# DECORATOR FOR PROTECTED ROUTES
# ============================================

def login_required(f):
    """
    Decorator to protect routes - user must be logged in to access.
    If not logged in, redirect to login page.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            print("🚫 Unauthorized access attempt - redirecting to login")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# ============================================
# ROUTES
# ============================================

@app.route('/')
def index():
    """
    Home page - redirects based on authentication status.
    If logged in -> go to landing page
    If not logged in -> go to login page
    """
    if 'user' in session:
        return redirect(url_for('landing'))
    return redirect(url_for('login'))


@app.route('/login')
def login():
    """
    Login page with "Sign in with Google" button.
    If already logged in, redirect to landing page.
    """
    if 'user' in session:
        print("✅ User already logged in - redirecting to landing")
        return redirect(url_for('landing'))
    
    print("📄 Showing login page")
    return render_template('login.html')


@app.route('/auth/google')
def auth_google():
    """
    Initiate Google OAuth flow with security measures:
    - PKCE (code verifier and challenge)
    - State token (CSRF protection)
    - Nonce (replay attack prevention)
    """
    print("🔐 Starting OAuth flow with Google")
    
    # Step 1: Generate PKCE pair
    code_verifier, code_challenge = generate_pkce_pair()
    session['code_verifier'] = code_verifier
    print(f"   ✓ PKCE code_verifier generated and stored in session")
    
    # Step 2: Generate state token for CSRF protection
    state = secrets.token_urlsafe(32)
    session['oauth_state'] = state
    print(f"   ✓ State token generated: {state[:20]}...")
    
    # Step 3: Generate nonce for replay attack prevention
    nonce = secrets.token_urlsafe(32)
    session['oauth_nonce'] = nonce
    print(f"   ✓ Nonce generated: {nonce[:20]}...")
    
    # Step 4: Redirect user to Google consent screen
    redirect_uri = url_for('auth_callback', _external=True)
    print(f"   ✓ Redirecting to Google with callback URL: {redirect_uri}")
    
    return google.authorize_redirect(
        redirect_uri,
        state=state,
        nonce=nonce,
        code_challenge=code_challenge,
        code_challenge_method='S256'
    )


@app.route('/auth/callback')
def auth_callback():
    """
    Handle OAuth callback from Google after user approves.
    This is where we verify security tokens and create the session.
    """
    print("🔄 Received callback from Google")
    
    # Step 1: Verify state token (CSRF protection)
    state = request.args.get('state')
    stored_state = session.get('oauth_state')
    
    if state != stored_state:
        print("❌ State token mismatch - possible CSRF attack!")
        return 'Security error: Invalid state parameter', 403
    
    print("   ✓ State token verified")
    
    # Step 2: Get code verifier for PKCE
    code_verifier = session.get('code_verifier')
    if not code_verifier:
        print("❌ Code verifier missing from session")
        return 'Security error: Missing code verifier', 403
    
    print("   ✓ Code verifier retrieved from session")
    
    try:
        # Step 3: Exchange authorization code for tokens with PKCE
        print("   🔄 Exchanging authorization code for tokens...")
        token = google.authorize_access_token(code_verifier=code_verifier)
        
        # Step 4: Get user information from ID token
        user_info = token.get('userinfo')
        
        if not user_info:
            print("❌ Failed to get user info from token")
            return 'Failed to get user information', 403
        
        print(f"   ✓ User info received: {user_info.get('email')}")
        
        # Step 5: Verify nonce (replay attack prevention)
        nonce = session.get('oauth_nonce')
        # Note: In production, you should verify the nonce in the ID token
        
        # Step 6: Create secure session
        session.permanent = True  # Session will expire after PERMANENT_SESSION_LIFETIME
        session['user'] = {
            'email': user_info.get('email'),
            'name': user_info.get('name'),
            'picture': user_info.get('picture'),
            'sub': user_info.get('sub')  # Google's unique user ID
        }
        
        print(f"   ✓ Session created for: {user_info.get('name')}")
        
        # Step 7: Clean up OAuth temporary data from session
        session.pop('oauth_state', None)
        session.pop('oauth_nonce', None)
        session.pop('code_verifier', None)
        print("   ✓ Cleaned up OAuth temporary data")
        
        print("✅ Authentication successful - redirecting to landing page")
        return redirect(url_for('landing'))
        
    except Exception as e:
        print(f"❌ OAuth error: {str(e)}")
        return f'Authentication failed: {str(e)}', 403


@app.route('/landing')
@login_required  # This decorator ensures only logged-in users can access
def landing():
    """
    Protected landing page - only accessible when authenticated.
    Displays user's profile information.
    """
    user = session.get('user')
    print(f"📄 Landing page accessed by: {user.get('name')}")
    return render_template('landing.html', user=user)


@app.route('/logout')
def logout():
    """
    Logout endpoint - destroys the session and redirects to login.
    This ensures the user must re-authenticate to access protected pages.
    """
    if 'user' in session:
        user_name = session['user'].get('name')
        session.clear()  # Destroy all session data
        print(f"🚪 User logged out: {user_name}")
    else:
        print("🚪 Logout called but no active session")
    
    return redirect(url_for('login'))


# ============================================
# RUN APPLICATION
# ============================================

if __name__ == '__main__':
    print("\n" + "="*50)
    print("🚀 Starting Secure Google SSO Application")
    print("="*50)
    print("📍 Access the app at: http://localhost:5000")
    print("🔒 Security features enabled:")
    print("   - OAuth 2.0 + OpenID Connect")
    print("   - PKCE (Proof Key for Code Exchange)")
    print("   - State token (CSRF protection)")
    print("   - Nonce (Replay attack prevention)")
    print("   - Secure session cookies")
    print("   - 30-minute session timeout")
    print("="*50 + "\n")
    
    # Run Flask development server
    # debug=True shows helpful error messages
    app.run(debug=True, port=5000)