from flask import Blueprint, render_template, request, redirect, url_for, flash, session, g
from datetime import datetime
from app.models import db, User, UserSession, LoginHistory, AuditLog
from app.utils.security import check_password, hash_password, record_audit_log
from app.utils.decorators import login_required, mfa_required

dashboard_bp = Blueprint('dashboard', __name__)

@dashboard_bp.route('/dashboard')
@login_required
@mfa_required
def index():
    user = g.current_user
    
    # Fetch recent logins
    recent_logins = LoginHistory.query.filter_by(user_id=user.id)\
        .order_by(LoginHistory.timestamp.desc()).limit(5).all()
        
    # Fetch active sessions count
    active_sessions_count = UserSession.query.filter_by(
        user_id=user.id, is_active=True
    ).count()
    
    # Calculate security score (0 to 100)
    sec_score = 40  # base
    if user.is_verified:
        sec_score += 20
    if user.mfa_enabled:
        sec_score += 30
    if user.failed_login_attempts == 0:
        sec_score += 10
        
    return render_template(
        'dashboard/index.html',
        user=user,
        recent_logins=recent_logins,
        active_sessions_count=active_sessions_count,
        sec_score=min(sec_score, 100)
    )


@dashboard_bp.route('/dashboard/profile', methods=['GET', 'POST'])
@login_required
@mfa_required
def profile():
    user = g.current_user
    
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'update_profile':
            username = request.form.get('username', '').strip()
            if username and username != user.username:
                if User.query.filter_by(username=username).first():
                    flash('Username already in use.', 'danger')
                else:
                    user.username = username
                    db.session.commit()
                    record_audit_log('PROFILE_UPDATE', 'INFO', user.id, user.username, details='Updated username.')
                    flash('Profile updated successfully.', 'success')
                    
        elif action == 'change_password':
            current_pwd = request.form.get('current_password', '')
            new_pwd = request.form.get('new_password', '')
            confirm_pwd = request.form.get('confirm_password', '')
            
            if not check_password(current_pwd, user.password_hash):
                flash('Current password is incorrect.', 'danger')
            elif len(new_pwd) < 8:
                flash('New password must be at least 8 characters.', 'danger')
            elif new_pwd != confirm_pwd:
                flash('New passwords do not match.', 'danger')
            else:
                user.password_hash = hash_password(new_pwd)
                db.session.commit()
                record_audit_log('PASSWORD_CHANGE', 'SUCCESS', user.id, user.username, details='Password changed successfully.')
                flash('Password changed successfully.', 'success')
                
    return render_template('dashboard/profile.html', user=user)


@dashboard_bp.route('/dashboard/sessions', methods=['GET', 'POST'])
@login_required
@mfa_required
def sessions():
    user = g.current_user
    current_token = session.get('session_token')
    
    if request.method == 'POST':
        action = request.form.get('action')
        sess_id = request.form.get('session_id')
        
        if action == 'revoke_single' and sess_id:
            sess_obj = UserSession.query.filter_by(id=sess_id, user_id=user.id).first()
            if sess_obj:
                sess_obj.is_active = False
                db.session.commit()
                record_audit_log('SESSION_REVOKED', 'WARNING', user.id, user.username, details=f'Revoked session from IP {sess_obj.ip_address}')
                flash('Session revoked successfully.', 'warning')
                
        elif action == 'revoke_others':
            UserSession.query.filter(
                UserSession.user_id == user.id,
                UserSession.session_token != current_token,
                UserSession.is_active == True
            ).update({'is_active': False}, synchronize_session=False)
            db.session.commit()
            record_audit_log('SESSIONS_REVOKED_ALL', 'WARNING', user.id, user.username, details='Revoked all other active sessions.')
            flash('All other active sessions terminated.', 'success')
            
    active_sessions = UserSession.query.filter_by(user_id=user.id, is_active=True)\
        .order_by(UserSession.last_activity.desc()).all()
        
    return render_template('dashboard/sessions.html', active_sessions=active_sessions, current_token=current_token)
