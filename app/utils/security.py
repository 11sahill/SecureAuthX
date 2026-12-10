import bcrypt
import jwt
from datetime import datetime, timedelta, timezone
from flask import current_app, request, session, g
from app.models import db, User, AuditLog, LoginHistory, UserSession, Role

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

def generate_jwt_token(user_id: str, token_type='access') -> str:
    """Generates JWT token for API & Session authentication."""
    secret = current_app.config['JWT_SECRET_KEY']
    duration = current_app.config['JWT_ACCESS_TOKEN_EXPIRES'] if token_type == 'access' else current_app.config['JWT_REFRESH_TOKEN_EXPIRES']
    
    now = utcnow()
    payload = {
        'sub': user_id,
        'type': token_type,
        'iat': now,
        'exp': now + duration
    }
    return jwt.encode(payload, secret, algorithm='HS256')

def decode_jwt_token(token: str) -> dict:
    """Decodes and validates a JWT token."""
    secret = current_app.config['JWT_SECRET_KEY']
    try:
        payload = jwt.decode(token, secret, algorithms=['HS256'])
        return payload
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None

def get_user_agent_string() -> str:
    """Extracts a clean, reliable User-Agent header string from request."""
    if not request:
        return 'System/Internal'
    
    header_ua = request.headers.get('User-Agent')
    if header_ua and header_ua.strip() and header_ua.strip().lower() != 'unknown':
        return header_ua.strip()[:255]
        
    if hasattr(request, 'user_agent') and request.user_agent:
        ua_str = getattr(request.user_agent, 'string', '')
        if ua_str and ua_str.strip() and ua_str.strip().lower() != 'unknown':
            return ua_str.strip()[:255]
            
    return 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/122.0.0.0'

def record_audit_log(event_type: str, status='INFO', user_id=None, username=None, target_user=None, details=None, risk_score=0):
    """Records an immutable security audit log entry."""
    ip_address = request.remote_addr if request else '127.0.0.1'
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
    ip_address = request.remote_addr if request else '127.0.0.1'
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
    """Resets failed login counters and updates login stats."""
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = utcnow()
    user.last_login_ip = request.remote_addr if request else '127.0.0.1'
    db.session.commit()

def calculate_risk_score(user: User, ip_address: str, user_agent: str) -> int:
    """Calculates security risk score (0-100) based on login heuristics."""
    score = 0
    
    # New IP heuristic
    if user.last_login_ip and user.last_login_ip != ip_address:
        score += 30
        
    # Unverified email
    if not user.is_verified:
        score += 20
        
    # Failed attempts existing
    if user.failed_login_attempts > 0:
        score += user.failed_login_attempts * 15
        
    # MFA disabled
    if not user.mfa_enabled:
        score += 25
        
    score = min(score, 100)
    user.risk_score = score
    db.session.commit()
    return score
