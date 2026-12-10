from functools import wraps
from flask import session, request, redirect, url_for, flash, jsonify, g
from datetime import datetime, timezone
from app.models import User, UserSession, db
from app.utils.security import decode_jwt_token

def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)

def get_current_user():
    """Retrieves current authenticated user from session or JWT header."""
    user_id = session.get('user_id')
    if user_id:
        # Check active session in DB
        session_token = session.get('session_token')
        if session_token:
            user_session = UserSession.query.filter_by(
                session_token=session_token,
                user_id=user_id,
                is_active=True
            ).first()
            
            if user_session and user_session.expires_at > utcnow():
                # Refresh activity
                user_session.last_activity = utcnow()
                db.session.commit()
                return db.session.get(User, user_id)
            else:
                # Invalid or expired session
                session.clear()
                return None
        return db.session.get(User, user_id)
        
    # Check Bearer JWT token in Authorization header
    auth_header = request.headers.get('Authorization')
    if auth_header and auth_header.startswith('Bearer '):
        token = auth_header.split(' ')[1]
        payload = decode_jwt_token(token)
        if payload and payload.get('sub'):
            return db.session.get(User, payload['sub'])
            
    return None

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if not user:
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'error': 'Unauthorized authentication required'}), 401
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('auth.login', next=request.url))
        
        if not user.is_active:
            session.clear()
            flash('Your account has been disabled by an administrator.', 'danger')
            return redirect(url_for('auth.login'))
            
        g.current_user = user
        return f(*args, **kwargs)
    return decorated_function

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            user = get_current_user()
            if not user:
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'error': 'Authentication required'}), 401
                return redirect(url_for('auth.login'))
                
            user_role = user.role.name if user.role else 'USER'
            if user_role not in roles:
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'error': 'Forbidden: Insufficient privileges'}), 403
                flash('Access Denied: You do not have permission to view this page.', 'danger')
                return redirect(url_for('dashboard.index'))
                
            g.current_user = user
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def mfa_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user = get_current_user()
        if user and user.mfa_enabled and not session.get('mfa_verified', False):
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'error': 'MFA verification required'}), 403
            return redirect(url_for('auth.mfa_verify'))
        return f(*args, **kwargs)
    return decorated_function

def jwt_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({'error': 'Missing or invalid Authorization header'}), 401
            
        token = auth_header.split(' ')[1]
        payload = decode_jwt_token(token)
        if not payload:
            return jsonify({'error': 'Invalid or expired token'}), 401
            
        user = db.session.get(User, payload.get('sub'))
        if not user or not user.is_active:
            return jsonify({'error': 'User account is inactive or not found'}), 401
            
        g.current_user = user
        return f(*args, **kwargs)
    return decorated_function
