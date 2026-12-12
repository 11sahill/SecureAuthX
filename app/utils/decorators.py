from functools import wraps
from flask import session, request, redirect, url_for, flash, jsonify, g, render_template
from datetime import datetime, timezone
from app.models import User, UserSession, db
from app.utils.security import decode_jwt_token, get_client_ip


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def get_current_user():
    """Retrieves current authenticated user from active session or Bearer JWT."""
    user_id = session.get('user_id')
    if user_id:
        session_token = session.get('session_token')
        if session_token:
            user_session = UserSession.query.filter_by(
                session_token=session_token,
                user_id=user_id,
                is_active=True
            ).first()

            if user_session and user_session.expires_at > utcnow():
                user_session.last_activity = utcnow()
                resolved_ip = get_client_ip()
                if resolved_ip and not user_session.ip_address:
                    user_session.ip_address = resolved_ip
                db.session.commit()
                return db.session.get(User, user_id)
            else:
                session.clear()
                return None
        return db.session.get(User, user_id)

    # Check Bearer JWT token in Authorization header
    auth_header = request.headers.get('Authorization')
    if auth_header and auth_header.startswith('Bearer '):
        token = auth_header.split(' ', 1)[1].strip()
        payload = decode_jwt_token(token)
        if payload and payload.get('sub') and payload.get('type') == 'access':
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
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'error': 'Account disabled'}), 403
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
                flash('Please log in to access this page.', 'warning')
                return redirect(url_for('auth.login', next=request.url))

            if not user.is_active:
                session.clear()
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'error': 'Account disabled'}), 403
                return redirect(url_for('auth.login'))

            if user.mfa_enabled and not session.get('mfa_verified', False):
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'error': 'MFA verification required'}), 403
                return redirect(url_for('auth.mfa_verify'))

            user_role = user.display_role
            allowed = {r.upper() for r in roles}
            if user_role not in allowed:
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'error': 'Forbidden: Insufficient privileges'}), 403
                return render_template('errors/403.html'), 403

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

        token = auth_header.split(' ', 1)[1].strip()
        payload = decode_jwt_token(token)
        if not payload or payload.get('type') != 'access':
            return jsonify({'error': 'Invalid or expired token'}), 401

        user = db.session.get(User, payload.get('sub'))
        if not user or not user.is_active:
            return jsonify({'error': 'User account is inactive or not found'}), 401

        g.current_user = user
        return f(*args, **kwargs)
    return decorated_function
