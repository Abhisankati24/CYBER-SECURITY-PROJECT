import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

class Config:
    # Secret key for signing session cookies and CSRF tokens
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    
    # SQLite Database Path
    DATABASE_PATH = os.environ.get("DATABASE_PATH") or os.path.join(BASE_DIR, "database.db")
    
    # Issuer name displayed inside Google / Microsoft Authenticator
    APP_ISSUER_NAME = os.environ.get("APP_ISSUER_NAME") or "CyberGuard 2FA"
    
    # Security Cookie Settings
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("FLASK_ENV") == "production"
    PERMANENT_SESSION_LIFETIME = 1800  # 30 minutes session timeout
    
    # CSRF Protection
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
