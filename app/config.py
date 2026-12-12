import os
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))


class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'secureauthx-super-secret-key-cyber-2026-prod!')

    # Database
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        'DATABASE_URL',
        f'sqlite:///{os.path.join(BASE_DIR, "secureauthx.db")}'
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Security Settings
    MAX_FAILED_LOGIN_ATTEMPTS = 5
    LOCKOUT_DURATION_MINUTES = 15
    SESSION_TIMEOUT_MINUTES = 60
    PERMANENT_SESSION_LIFETIME = timedelta(days=7)

    # Mandatory Login OTP Settings
    OTP_EXPIRY_MINUTES = 5
    OTP_MAX_ATTEMPTS = 5
    OTP_RESEND_COOLDOWN_SECONDS = 30

    # Reverse Proxy / Render Real IP Settings
    # Default 1 hop for Render reverse proxy; ignores forwarded headers from untrusted peers
    TRUSTED_PROXY_COUNT = int(os.environ.get('TRUSTED_PROXY_COUNT', '1'))
    TRUSTED_PROXY_CIDRS = tuple(
        c.strip() for c in os.environ.get(
            'TRUSTED_PROXY_CIDRS',
            '127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16'
        ).split(',') if c.strip()
    )

    # JWT Settings
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY', 'secureauthx-jwt-super-secret-key-9988!')
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=2)
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=7)

    # SMTP / Mail Settings
    MAIL_SERVER = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
    MAIL_PORT = int(os.environ.get('MAIL_PORT', 587))
    MAIL_USE_TLS = os.environ.get('MAIL_USE_TLS', 'true').lower() in ['true', 'on', '1']
    MAIL_USERNAME = os.environ.get('MAIL_USERNAME', '')
    MAIL_PASSWORD = os.environ.get('MAIL_PASSWORD', '')
    MAIL_DEFAULT_SENDER = os.environ.get('MAIL_DEFAULT_SENDER', 'noreply@secureauthx.io')

    # App Settings
    APP_NAME = "SecureAuthX"
    DEV_MODE_MAIL_LOG = True
