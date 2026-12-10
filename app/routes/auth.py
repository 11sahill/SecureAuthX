from flask import Blueprint, render_template, request, redirect, url_for, flash, session, g
from datetime import datetime, timedelta, timezone
import secrets
from app.models import db, User, Role, UserSession
from app.utils.security import (
    hash_password, check_password, handle_failed_login, handle_successful_login,
    record_audit_log, record_login_attempt, calculate_risk_score, generate_jwt_token,
    get_user_agent_string
)
from app.utils.mfa import verify_totp_code, verify_and_consume_recovery_code
from app.utils.email import send_verification_email, send_password_reset_email
from app.utils.decorators import get_current_user, login_required

def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if get_current_user():
        return redirect(url_for('dashboard.index'))
        
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        # Input Validation
        if not username or not email or not password:
            flash('All fields are required.', 'danger')
            return render_template('auth/register.html')
            
        if len(username) < 3:
            flash('Username must be at least 3 characters.', 'danger')
            return render_template('auth/register.html')
            
        if len(password) < 8:
            flash('Password must be at least 8 characters long.', 'danger')
            return render_template('auth/register.html')
            
        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('auth/register.html')
            
        # Check existing user
        if User.query.filter_by(username=username).first():
            flash('Username is already registered.', 'danger')
            return render_template('auth/register.html')
            
        if User.query.filter_by(email=email).first():
            flash('Email address is already registered.', 'danger')
            return render_template('auth/register.html')
            
        # Create User
        user_role = Role.query.filter_by(name='USER').first()
        hashed_pwd = hash_password(password)
        
        new_user = User(
            username=username,
            email=email,
            password_hash=hashed_pwd,
            role_id=user_role.id if user_role else 3,
            is_active=True,
            is_verified=False
        )
        db.session.add(new_user)
        db.session.commit()
        
        # Send Verification Email
        verify_url = send_verification_email(new_user)
        
        record_audit_log(
            event_type='USER_REGISTER',
            status='SUCCESS',
            user_id=new_user.id,
            username=new_user.username,
            details=f'New user registered: {new_user.username} ({new_user.email})'
        )
        
        flash(f'Registration successful! A verification link has been sent to {email}. (Dev Link: {verify_url})', 'success')
        return redirect(url_for('auth.login'))
        
    return render_template('auth/register.html')


@auth_bp.route('/verify-email/<token>')
def verify_email(token):
    user = User.query.filter_by(verification_token=token).first()
    
    if not user:
        flash('Invalid or expired verification token.', 'danger')
        return redirect(url_for('auth.login'))
        
    if user.verification_token_expiry and user.verification_token_expiry < utcnow():
        flash('Verification link has expired. Please log in and request a new one.', 'warning')
        return redirect(url_for('auth.login'))
        
    user.is_verified = True
    user.verification_token = None
    user.verification_token_expiry = None
    db.session.commit()
    
    record_audit_log(
        event_type='EMAIL_VERIFIED',
        status='SUCCESS',
        user_id=user.id,
        username=user.username,
        details='User successfully verified email address.'
    )
    
    flash('Email address verified successfully! You can now log in.', 'success')
    return redirect(url_for('auth.login'))


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if get_current_user() and session.get('mfa_verified', True):
        return redirect(url_for('dashboard.index'))
        
    if request.method == 'POST':
        login_input = request.form.get('login_input', '').strip()  # Username or Email
        password = request.form.get('password', '')
        remember = request.form.get('remember') == 'on'
        
        if not login_input or not password:
            flash('Username/Email and password are required.', 'danger')
            return render_template('auth/login.html')
            
        user = User.query.filter(
            (User.username == login_input) | (User.email == login_input.lower())
        ).first()
        
        if not user:
            record_login_attempt(username=login_input, status='FAILED', failure_reason='User Not Found')
            record_audit_log(
                event_type='LOGIN_FAILED',
                status='WARNING',
                username=login_input,
                details='Login failed: Non-existent account name provided.',
                risk_score=40
            )
            flash('Invalid credentials.', 'danger')
            return render_template('auth/login.html')
            
        # Check if disabled
        if not user.is_active:
            flash('Account disabled. Please contact system administrator.', 'danger')
            return render_template('auth/login.html')
            
        # Check Account Lockout
        if user.is_locked:
            minutes_left = int((user.locked_until - utcnow()).total_seconds() / 60) + 1
            record_login_attempt(username=user.username, user_id=user.id, status='LOCKED', failure_reason='Account Currently Locked')
            flash(f'Account is locked due to multiple failed login attempts. Please try again in {minutes_left} minutes.', 'danger')
            return render_template('auth/login.html')
            
        # Check Password
        if not check_password(password, user.password_hash):
            handle_failed_login(user)
            record_login_attempt(username=user.username, user_id=user.id, status='FAILED', failure_reason='Invalid Password')
            record_audit_log(
                event_type='LOGIN_FAILED',
                status='WARNING',
                user_id=user.id,
                username=user.username,
                details=f'Invalid password attempt ({user.failed_login_attempts} failed attempts).',
                risk_score=35
            )
            flash('Invalid credentials.', 'danger')
            return render_template('auth/login.html')
            
        # Calculate Risk Score
        ip_addr = request.remote_addr or '127.0.0.1'
        ua_str = get_user_agent_string()
        calculate_risk_score(user, ip_addr, ua_str)
        
        # Successful Password Validation
        handle_successful_login(user)
        
        # Store initial session info
        session.permanent = remember
        session['user_id'] = user.id
        
        # Create UserSession object
        session_token = secrets.token_urlsafe(32)
        expiry_days = 7 if remember else 1
        
        user_sess = UserSession(
            session_token=session_token,
            user_id=user.id,
            ip_address=ip_addr,
            user_agent=ua_str[:255],
            device_info=request.user_agent.platform or 'Browser',
            created_at=utcnow(),
            last_activity=utcnow(),
            expires_at=utcnow() + timedelta(days=expiry_days),
            is_active=True
        )
        db.session.add(user_sess)
        db.session.commit()
        
        session['session_token'] = session_token
        
        # MFA Check
        if user.mfa_enabled:
            session['mfa_pending'] = True
            session['mfa_verified'] = False
            record_audit_log(
                event_type='MFA_CHALLENGE_ISSUED',
                status='INFO',
                user_id=user.id,
                username=user.username,
                details='Password authenticated. Promoted for 2FA TOTP code.'
            )
            return redirect(url_for('auth.mfa_verify'))
            
        # No MFA required
        session['mfa_verified'] = True
        record_login_attempt(username=user.username, user_id=user.id, status='SUCCESS')
        record_audit_log(
            event_type='LOGIN_SUCCESS',
            status='SUCCESS',
            user_id=user.id,
            username=user.username,
            details=f'User logged in successfully without 2FA.'
        )
        
        flash(f'Welcome back, {user.username}!', 'success')
        next_page = request.args.get('next')
        return redirect(next_page or url_for('dashboard.index'))
        
    return render_template('auth/login.html')


@auth_bp.route('/mfa-verify', methods=['GET', 'POST'])
def mfa_verify():
    user_id = session.get('user_id')
    if not user_id:
        return redirect(url_for('auth.login'))
        
    user = db.session.get(User, user_id)
    if not user or not user.mfa_enabled:
        session['mfa_verified'] = True
        return redirect(url_for('dashboard.index'))
        
    if request.method == 'POST':
        totp_code = request.form.get('totp_code', '').strip()
        recovery_code = request.form.get('recovery_code', '').strip()
        
        # Verify Recovery Code first if supplied
        if recovery_code:
            if verify_and_consume_recovery_code(user, recovery_code):
                session['mfa_verified'] = True
                session.pop('mfa_pending', None)
                record_audit_log(
                    event_type='RECOVERY_CODE_USED',
                    status='WARNING',
                    user_id=user.id,
                    username=user.username,
                    details='User logged in using a single-use emergency recovery code.',
                    risk_score=50
                )
                record_login_attempt(username=user.username, user_id=user.id, status='SUCCESS')
                flash('Emergency recovery code accepted! Please generate new recovery codes if running low.', 'warning')
                return redirect(url_for('dashboard.index'))
            else:
                record_audit_log(
                    event_type='RECOVERY_CODE_FAILED',
                    status='WARNING',
                    user_id=user.id,
                    username=user.username,
                    details='Invalid emergency recovery code attempted.'
                )
                flash('Invalid recovery code.', 'danger')
                return render_template('auth/mfa_verify.html')
                
        # Verify 6-digit TOTP
        if verify_totp_code(user.mfa_secret, totp_code):
            session['mfa_verified'] = True
            session.pop('mfa_pending', None)
            record_login_attempt(username=user.username, user_id=user.id, status='SUCCESS')
            record_audit_log(
                event_type='MFA_VERIFIED',
                status='SUCCESS',
                user_id=user.id,
                username=user.username,
                details='TOTP MFA code verified successfully.'
            )
            flash('Multi-factor authentication verified.', 'success')
            return redirect(url_for('dashboard.index'))
        else:
            record_audit_log(
                event_type='MFA_FAILED',
                status='WARNING',
                user_id=user.id,
                username=user.username,
                details='Invalid TOTP 6-digit code submitted.'
            )
            flash('Invalid 6-digit authenticator code. Please check your phone app.', 'danger')
            
    return render_template('auth/mfa_verify.html')


@auth_bp.route('/logout')
def logout():
    user_id = session.get('user_id')
    session_token = session.get('session_token')
    
    if session_token:
        user_sess = UserSession.query.filter_by(session_token=session_token).first()
        if user_sess:
            user_sess.is_active = False
            db.session.commit()
            
    if user_id:
        user = db.session.get(User, user_id)
        if user:
            record_audit_log(
                event_type='LOGOUT',
                status='INFO',
                user_id=user.id,
                username=user.username,
                details='User session terminated normally.'
            )
            
    session.clear()
    flash('You have been logged out securely.', 'info')
    return redirect(url_for('auth.login'))


@auth_bp.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        user = User.query.filter_by(email=email).first()
        
        if user:
            reset_url = send_password_reset_email(user)
            record_audit_log(
                event_type='PASSWORD_RESET_REQUEST',
                status='INFO',
                user_id=user.id,
                username=user.username,
                details='Password reset requested via email.'
            )
            flash(f'Password reset link sent to {email}. (Dev Link: {reset_url})', 'success')
        else:
            flash('If an account exists with that email, a password reset link has been sent.', 'info')
            
        return redirect(url_for('auth.login'))
        
    return render_template('auth/forgot_password.html')


@auth_bp.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    user = User.query.filter_by(reset_password_token=token).first()
    
    if not user or not user.reset_password_expiry or user.reset_password_expiry < utcnow():
        flash('Invalid or expired password reset link.', 'danger')
        return redirect(url_for('auth.forgot_password'))
        
    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        if len(password) < 8:
            flash('Password must be at least 8 characters long.', 'danger')
            return render_template('auth/reset_password.html', token=token)
            
        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('auth/reset_password.html', token=token)
            
        user.password_hash = hash_password(password)
        user.reset_password_token = None
        user.reset_password_expiry = None
        user.failed_login_attempts = 0
        user.locked_until = None
        db.session.commit()
        
        record_audit_log(
            event_type='PASSWORD_RESET_COMPLETE',
            status='SUCCESS',
            user_id=user.id,
            username=user.username,
            details='Password reset completed successfully.'
        )
        
        flash('Your password has been reset successfully! You can now log in.', 'success')
        return redirect(url_for('auth.login'))
        
    return render_template('auth/reset_password.html', token=token)
