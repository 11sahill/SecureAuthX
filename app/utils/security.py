import bcrypt
import ipaddress
import jwt
import re
from datetime import datetime, timedelta, timezone
from flask import current_app, has_request_context, request
from app.models import db, User, AuditLog, LoginHistory


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def hash_password(password: str) -> str:
    """Hashes password using bcrypt with salt."""
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')


def check_password(password: str, hashed_password: str) -> bool:
    """Verifies plain password against hashed password."""
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))
    except Exception:
        return False


def generate_jwt_token(user_id: str, token_type='access', extra_claims=None) -> str:
    """Generates JWT token for API & Session authentication."""
    secret = current_app.config['JWT_SECRET_KEY']
    if token_type == 'otp_challenge':
        duration = timedelta(minutes=int(current_app.config.get('OTP_EXPIRY_MINUTES', 5)))
    elif token_type == 'access':
        duration = current_app.config['JWT_ACCESS_TOKEN_EXPIRES']
    else:
        duration = current_app.config['JWT_REFRESH_TOKEN_EXPIRES']

    now = utcnow()
    payload = {
        'sub': user_id,
        'type': token_type,
        'iat': now,
        'exp': now + duration
    }
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, secret, algorithm='HS256')


def decode_jwt_token(token: str) -> dict:
    """Decodes and validates a JWT token."""
    secret = current_app.config['JWT_SECRET_KEY']
    try:
        payload = jwt.decode(token, secret, algorithms=['HS256'])
        return payload
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def get_client_ip():
    """Returns the validated IPv4/IPv6 client IP resolved via TrustedProxyMiddleware, or None."""
    if not has_request_context() or not request:
        return None

    candidate = (request.remote_addr or '').strip()
    if not candidate:
        return None

    # Strip IPv6 brackets or port if a proxy supplied host:port
    if candidate.startswith('[') and ']' in candidate:
        candidate = candidate[1:candidate.index(']')]

    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def get_user_agent_string() -> str:
    """Extracts reliable User-Agent header string from request, or 'Unknown'."""
    if not has_request_context() or not request:
        return 'Unknown'

    header_ua = request.headers.get('User-Agent')
    if header_ua and header_ua.strip() and header_ua.strip().lower() != 'unknown':
        return header_ua.strip()[:255]

    if hasattr(request, 'user_agent') and request.user_agent:
        ua_str = getattr(request.user_agent, 'string', '')
        if ua_str and ua_str.strip() and ua_str.strip().lower() != 'unknown':
            return ua_str.strip()[:255]

    return 'Unknown'


def parse_device_info(user_agent_str: str) -> dict:
    """Best-effort User-Agent classification into device_type, os, and browser."""
    ua = (user_agent_str or '').strip()
    if not ua or ua.lower() in ('unknown', 'system/internal'):
        return {
            'device_type': 'Unknown',
            'os': 'Unknown',
            'browser': 'Unknown',
            'summary': 'Unknown',
        }

    # Browser detection (ordered carefully to avoid Safari/Chrome false positives)
    if re.search(r'\bEdg(?:A|iOS)?/', ua):
        browser = 'Edge'
    elif re.search(r'\b(?:OPR|Opera)/', ua):
        browser = 'Opera'
    elif 'SamsungBrowser/' in ua:
        browser = 'Samsung Internet'
    elif re.search(r'\b(?:Firefox|FxiOS)/', ua):
        browser = 'Firefox'
    elif re.search(r'\b(?:Chrome|CriOS)/', ua):
        browser = 'Chrome'
    elif 'Safari/' in ua and 'Chrome/' not in ua and 'Chromium/' not in ua:
        browser = 'Safari'
    elif 'MSIE ' in ua or 'Trident/' in ua:
        browser = 'Internet Explorer'
    else:
        browser = 'Unknown'

    # Operating system detection (iOS before macOS; Android before Linux)
    if 'Windows' in ua:
        os_name = 'Windows'
    elif 'Android' in ua:
        os_name = 'Android'
    elif any(tok in ua for tok in ('iPhone', 'iPad', 'iPod')):
        os_name = 'iOS'
    elif 'Macintosh' in ua or 'Mac OS X' in ua:
        os_name = 'macOS'
    elif 'CrOS' in ua or 'Linux' in ua or 'X11' in ua:
        os_name = 'Linux'
    else:
        os_name = 'Unknown'

    # Device type (best-effort from UA; browsers do not expose laptop vs desktop hardware reliably)
    if any(tok in ua for tok in ('iPad', 'Tablet', 'PlayBook', 'Silk')) or ('Android' in ua and 'Mobile' not in ua):
        device_type = 'Tablet'
    elif any(tok in ua for tok in ('Mobile', 'iPhone', 'iPod', 'Windows Phone', 'BlackBerry', 'Opera Mini')):
        device_type = 'Mobile'
    elif 'CrOS' in ua:
        device_type = 'Laptop'
    elif os_name in ('Windows', 'macOS', 'Linux'):
        device_type = 'Desktop'
    else:
        device_type = 'Unknown'

    parts = [p for p in (device_type, os_name, browser) if p != 'Unknown']
    summary = ' · '.join(parts) if parts else 'Unknown'
    return {
        'device_type': device_type,
        'os': os_name,
        'browser': browser,
        'summary': summary,
    }


def record_audit_log(event_type: str, status='INFO', user_id=None, username=None, target_user=None, details=None, risk_score=0):
    """Records an immutable security audit log entry."""
    ip_address = get_client_ip()
    user_agent = get_user_agent_string()

    audit = AuditLog(
        event_type=event_type,
        status=status,
        user_id=user_id,
        username=username,
        target_user=target_user,
        ip_address=ip_address,
        user_agent=user_agent,
        details=details,
        risk_score=risk_score,
        timestamp=utcnow()
    )
    db.session.add(audit)
    db.session.commit()


def record_login_attempt(username: str, status: str, user_id=None, failure_reason=None):
    """Logs login history event."""
    ip_address = get_client_ip()
    user_agent = get_user_agent_string()

    entry = LoginHistory(
        user_id=user_id,
        username=username,
        ip_address=ip_address,
        user_agent=user_agent,
        status=status,
        failure_reason=failure_reason,
        timestamp=utcnow()
    )
    db.session.add(entry)
    db.session.commit()


def handle_failed_login(user: User):
    """Increments failed login counter and triggers lockout if max threshold reached."""
    max_attempts = current_app.config['MAX_FAILED_LOGIN_ATTEMPTS']
    lockout_minutes = current_app.config['LOCKOUT_DURATION_MINUTES']

    user.failed_login_attempts += 1
    if user.failed_login_attempts >= max_attempts:
        user.locked_until = utcnow() + timedelta(minutes=lockout_minutes)
        record_audit_log(
            event_type='ACCOUNT_LOCKOUT',
            status='CRITICAL',
            user_id=user.id,
            username=user.username,
            details=f'Account locked for {lockout_minutes} minutes due to {user.failed_login_attempts} consecutive failed login attempts.',
            risk_score=85
        )
    db.session.commit()


def handle_successful_login(user: User):
    """Resets failed login counters and updates login stats with resolved client IP."""
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = utcnow()
    resolved_ip = get_client_ip()
    if resolved_ip:
        user.last_login_ip = resolved_ip
    db.session.commit()


def calculate_risk_score(user: User, ip_address: str, user_agent: str) -> int:
    """Calculates security risk score (0-100) based on login heuristics."""
    score = 0

    if user.last_login_ip and ip_address and user.last_login_ip != ip_address:
        score += 30
    if not user.is_verified:
        score += 20
    if user.failed_login_attempts > 0:
        score += user.failed_login_attempts * 15
    if not user.mfa_enabled:
        score += 25

    score = min(score, 100)
    user.risk_score = score
    db.session.commit()
    return score
