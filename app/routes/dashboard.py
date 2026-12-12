from flask import Blueprint, render_template, request, redirect, url_for, flash, session, g
from app.models import db, User, UserSession, LoginHistory, AuditLog
from app.utils.security import check_password, hash_password, record_audit_log, get_client_ip
from app.utils.decorators import login_required, mfa_required

dashboard_bp = Blueprint('dashboard', __name__)


def _calculate_security_score(user):
    """Compute a 0-100 posture score from real account security attributes."""
    sec_score = 40
    if user.is_verified:
        sec_score += 20
    if user.mfa_enabled:
        sec_score += 30
    if user.failed_login_attempts == 0:
        sec_score += 10
    return min(sec_score, 100)


def _handle_password_change(user, current_pwd, new_pwd, confirm_pwd):
    """Validate and update a user's password, logging an audit event."""
    if not check_password(current_pwd, user.password_hash):
        flash('Current password is incorrect.', 'danger')
        return False
    if len(new_pwd) < 8:
        flash('New password must be at least 8 characters.', 'danger')
        return False
    if new_pwd != confirm_pwd:
        flash('New passwords do not match.', 'danger')
        return False
    if check_password(new_pwd, user.password_hash):
        flash('New password must differ from your current password.', 'warning')
        return False

    user.password_hash = hash_password(new_pwd)
    db.session.commit()
    record_audit_log('PASSWORD_CHANGE', 'SUCCESS', user.id, user.username, details='Password changed successfully.')
    flash('Password changed successfully.', 'success')
    return True


def _build_security_recommendations(user, active_sessions_count):
    """Derive actionable recommendations strictly from real account telemetry."""
    recommendations = []
    if not user.mfa_enabled:
        recommendations.append({
            'severity': 'CRITICAL',
            'title': 'Enable Two-Factor Authentication',
            'description': 'Protect your account against credential compromise using Google Authenticator TOTP.',
            'action_label': 'Enable 2FA',
            'action_url': url_for('mfa.setup'),
        })
    if not user.is_verified:
        recommendations.append({
            'severity': 'WARNING',
            'title': 'Email Verification Pending',
            'description': 'Verify your registered email address to complete account ownership verification.',
            'action_label': None,
            'action_url': None,
        })
    if active_sessions_count > 1:
        recommendations.append({
            'severity': 'INFO',
            'title': f'{active_sessions_count} Active Device Sessions Detected',
            'description': 'Review open sessions and revoke any unrecognized device tokens.',
            'action_label': 'Review Sessions',
            'action_url': url_for('dashboard.sessions'),
        })
    if user.risk_score >= 30:
        recommendations.append({
            'severity': 'WARNING',
            'title': f'Elevated Account Risk Index ({user.risk_score})',
            'description': 'Recent suspicious sign-in activity elevated your risk score. Rotate your password and audit sessions.',
            'action_label': 'Audit Sessions',
            'action_url': url_for('dashboard.sessions'),
        })
    if user.failed_login_attempts > 0:
        recommendations.append({
            'severity': 'WARNING',
            'title': f'{user.failed_login_attempts} Recent Failed Login Attempt(s)',
            'description': 'Unsuccessful sign-in attempts were recorded prior to your last successful authentication.',
            'action_label': None,
            'action_url': None,
        })
    return recommendations


@dashboard_bp.route('/dashboard')
@login_required
@mfa_required
def index():
    user = g.current_user
    recent_logins = LoginHistory.query.filter_by(user_id=user.id)\
        .order_by(LoginHistory.timestamp.desc()).limit(5).all()
    active_sessions_count = UserSession.query.filter_by(
        user_id=user.id, is_active=True
    ).count()

    return render_template(
        'dashboard/index.html',
        user=user,
        recent_logins=recent_logins,
        active_sessions_count=active_sessions_count,
        sec_score=_calculate_security_score(user),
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
            if not username or len(username) < 3 or len(username) > 64:
                flash('Username must be between 3 and 64 characters.', 'danger')
            elif username != user.username:
                if User.query.filter_by(username=username).first():
                    flash('Username already in use.', 'danger')
                else:
                    user.username = username
                    db.session.commit()
                    record_audit_log('PROFILE_UPDATE', 'INFO', user.id, user.username, details='Updated username.')
                    flash('Profile updated successfully.', 'success')
            else:
                flash('No changes detected for username.', 'info')
            return redirect(url_for('dashboard.profile'))

        if action == 'change_password':
            _handle_password_change(
                user,
                request.form.get('current_password', ''),
                request.form.get('new_password', ''),
                request.form.get('confirm_password', ''),
            )
            return redirect(url_for('dashboard.profile'))

    return render_template('dashboard/profile.html', user=user)


@dashboard_bp.route('/dashboard/security', methods=['GET', 'POST'])
@login_required
@mfa_required
def security():
    user = g.current_user

    if request.method == 'POST':
        action = request.form.get('action', 'change_password')
        if action == 'change_password':
            _handle_password_change(
                user,
                request.form.get('current_password', ''),
                request.form.get('new_password', ''),
                request.form.get('confirm_password', ''),
            )
        return redirect(url_for('dashboard.security'))

    active_sessions_count = UserSession.query.filter_by(
        user_id=user.id, is_active=True
    ).count()
    recent_logins = LoginHistory.query.filter_by(user_id=user.id)\
        .order_by(LoginHistory.timestamp.desc()).limit(8).all()
    security_events = AuditLog.query.filter_by(user_id=user.id)\
        .order_by(AuditLog.timestamp.desc()).limit(8).all()
    recommendations = _build_security_recommendations(user, active_sessions_count)

    return render_template(
        'dashboard/security.html',
        user=user,
        sec_score=_calculate_security_score(user),
        active_sessions_count=active_sessions_count,
        recent_logins=recent_logins,
        security_events=security_events,
        recommendations=recommendations,
    )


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

        return redirect(url_for('dashboard.sessions'))

    active_sessions = UserSession.query.filter_by(user_id=user.id, is_active=True)\
        .order_by(UserSession.last_activity.desc()).all()

    return render_template(
        'dashboard/sessions.html',
        user=user,
        active_sessions=active_sessions,
        current_token=current_token,
        client_ip=get_client_ip(),
    )
