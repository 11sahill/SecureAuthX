from flask import Blueprint, render_template, request, redirect, url_for, flash, g, Response, jsonify
from datetime import datetime, timedelta, timezone
import csv
import io
from app.models import db, User, Role, AuditLog, UserSession, LoginHistory
from app.utils.security import record_audit_log
from app.utils.decorators import role_required

def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)

admin_bp = Blueprint('admin', __name__, url_prefix='/admin')

@admin_bp.route('')
@admin_bp.route('/')
@role_required('ADMIN', 'AUDITOR')
def index():
    # Metrics
    total_users = User.query.count()
    mfa_users = User.query.filter_by(mfa_enabled=True).count()
    locked_users = User.query.filter(User.locked_until > utcnow()).count()
    active_sessions = UserSession.query.filter_by(is_active=True).count()
    
    mfa_percentage = round((mfa_users / total_users * 100), 1) if total_users > 0 else 0
    
    recent_logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(10).all()
    high_risk_users = User.query.filter(User.risk_score >= 50).order_by(User.risk_score.desc()).all()
    
    # Telemetry data for charts
    # Login attempts last 7 days
    login_stats = {
        'success': LoginHistory.query.filter_by(status='SUCCESS').count(),
        'failed': LoginHistory.query.filter_by(status='FAILED').count(),
        'locked': LoginHistory.query.filter_by(status='LOCKED').count()
    }
    
    return render_template(
        'admin/index.html',
        total_users=total_users,
        mfa_users=mfa_users,
        mfa_percentage=mfa_percentage,
        locked_users=locked_users,
        active_sessions=active_sessions,
        recent_logs=recent_logs,
        high_risk_users=high_risk_users,
        login_stats=login_stats
    )


@admin_bp.route('/users', methods=['GET', 'POST'])
@role_required('ADMIN')
def users():
    if request.method == 'POST':
        action = request.form.get('action')
        target_user_id = request.form.get('user_id')
        target_user = db.session.get(User, target_user_id)
        
        if target_user:
            if action == 'toggle_lock':
                if target_user.is_locked:
                    target_user.locked_until = None
                    target_user.failed_login_attempts = 0
                    record_audit_log('ADMIN_UNLOCK_ACCOUNT', 'SUCCESS', g.current_user.id, g.current_user.username, target_user.username, 'Unlocked user account.')
                    flash(f'Account for {target_user.username} unlocked.', 'success')
                else:
                    target_user.locked_until = utcnow() + timedelta(days=365)
                    record_audit_log('ADMIN_LOCK_ACCOUNT', 'WARNING', g.current_user.id, g.current_user.username, target_user.username, 'Manually locked user account.')
                    flash(f'Account for {target_user.username} locked.', 'warning')
                    
            elif action == 'toggle_active':
                target_user.is_active = not target_user.is_active
                status_str = 'enabled' if target_user.is_active else 'disabled'
                record_audit_log('ADMIN_TOGGLE_ACTIVE', 'WARNING', g.current_user.id, g.current_user.username, target_user.username, f'Account status changed to {status_str}.')
                flash(f'Account {target_user.username} has been {status_str}.', 'info')
                
            elif action == 'change_role':
                new_role_name = request.form.get('role_name')
                role_obj = Role.query.filter_by(name=new_role_name).first()
                if role_obj:
                    target_user.role_id = role_obj.id
                    record_audit_log('ADMIN_ROLE_CHANGE', 'WARNING', g.current_user.id, g.current_user.username, target_user.username, f'Role changed to {new_role_name}.')
                    flash(f'Role for {target_user.username} changed to {new_role_name}.', 'success')

            elif action == 'reset_mfa':
                target_user.mfa_enabled = False
                target_user.mfa_secret = None
                record_audit_log('ADMIN_RESET_MFA', 'WARNING', g.current_user.id, g.current_user.username, target_user.username, 'Reset 2FA authentication for user.')
                flash(f'2FA for {target_user.username} has been reset and disabled.', 'success')
                    
            db.session.commit()
            
    all_users = User.query.order_by(User.created_at.desc()).all()
    all_roles = Role.query.all()
    return render_template('admin/users.html', users=all_users, roles=all_roles)


@admin_bp.route('/audit-logs')
@role_required('ADMIN', 'AUDITOR')
def audit_logs():
    q = request.args.get('q', '').strip()
    status_filter = request.args.get('status', '').strip()
    event_filter = (request.args.get('event_type') or request.args.get('event') or '').strip()
    page = request.args.get('page', 1, type=int)
    
    query = AuditLog.query
    
    if q:
        query = query.filter(
            (AuditLog.username.ilike(f'%{q}%')) |
            (AuditLog.event_type.ilike(f'%{q}%')) |
            (AuditLog.ip_address.ilike(f'%{q}%')) |
            (AuditLog.details.ilike(f'%{q}%'))
        )
        
    if status_filter:
        query = query.filter(AuditLog.status == status_filter)
        
    if event_filter:
        query = query.filter(AuditLog.event_type == event_filter)
        
    pagination = query.order_by(AuditLog.timestamp.desc()).paginate(page=page, per_page=20, error_out=False)
    logs = pagination.items
    
    return render_template(
        'admin/audit_logs.html',
        logs=logs,
        pagination=pagination,
        q=q,
        status_filter=status_filter,
        event_filter=event_filter
    )


@admin_bp.route('/audit-logs/export')
@role_required('ADMIN', 'AUDITOR')
def export_audit_logs():
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(1000).all()
    
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Timestamp (UTC)', 'Event Type', 'Status', 'User ID', 'Username', 'Target User', 'IP Address', 'User Agent', 'Risk Score', 'Details'])
    
    for log in logs:
        writer.writerow([
            log.id,
            log.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            log.event_type,
            log.status,
            log.user_id or '',
            log.username or '',
            log.target_user or '',
            log.ip_address or '',
            log.user_agent or '',
            log.risk_score,
            log.details or ''
        ])
        
    output.seek(0)
    
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-disposition": "attachment; filename=secureauthx_audit_logs.csv"}
    )
