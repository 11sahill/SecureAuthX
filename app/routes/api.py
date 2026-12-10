from flask import Blueprint, request, jsonify, g
from datetime import datetime, timezone
from app.models import db, User, AuditLog
from app.utils.security import check_password, generate_jwt_token, handle_failed_login, handle_successful_login, record_audit_log
from app.utils.decorators import jwt_required

def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)

api_bp = Blueprint('api', __name__, url_prefix='/api/v1')

@api_bp.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'healthy',
        'service': 'SecureAuthX Core Auth Engine',
        'timestamp': utcnow().isoformat()
    }), 200


@api_bp.route('/auth/login', methods=['POST'])
def api_login():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')
    
    if not username or not password:
        return jsonify({'error': 'Username and password are required'}), 400
        
    user = User.query.filter(
        (User.username == username) | (User.email == username.lower())
    ).first()
    
    if not user:
        return jsonify({'error': 'Invalid credentials'}), 401
        
    if not user.is_active:
        return jsonify({'error': 'Account disabled'}), 403
        
    if user.is_locked:
        return jsonify({'error': 'Account locked due to multiple failed login attempts'}), 423
        
    if not check_password(password, user.password_hash):
        handle_failed_login(user)
        return jsonify({'error': 'Invalid credentials'}), 401
        
    handle_successful_login(user)
    
    access_token = generate_jwt_token(user.id, token_type='access')
    refresh_token = generate_jwt_token(user.id, token_type='refresh')
    
    record_audit_log(
        event_type='API_LOGIN_SUCCESS',
        status='SUCCESS',
        user_id=user.id,
        username=user.username,
        details='Authenticated via REST API JWT.'
    )
    
    return jsonify({
        'message': 'Authentication successful',
        'access_token': access_token,
        'refresh_token': refresh_token,
        'token_type': 'Bearer',
        'user': user.to_dict()
    }), 200


@api_bp.route('/user/profile', methods=['GET'])
@jwt_required
def api_profile():
    user = g.current_user
    return jsonify({
        'user': user.to_dict()
    }), 200


@api_bp.route('/audit-logs', methods=['GET'])
@jwt_required
def api_audit_logs():
    user = g.current_user
    if user.role.name not in ['ADMIN', 'AUDITOR']:
        return jsonify({'error': 'Forbidden'}), 403
        
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(100).all()
    return jsonify({
        'count': len(logs),
        'logs': [log.to_dict() for log in logs]
    }), 200
