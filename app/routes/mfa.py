from flask import Blueprint, render_template, request, redirect, url_for, flash, session, g, Response
from app.models import db, User
from app.utils.security import check_password, record_audit_log
from app.utils.mfa import (
    generate_totp_secret, get_totp_uri, generate_qr_code_base64,
    verify_totp_code, generate_recovery_codes
)
from app.utils.decorators import login_required, mfa_required

mfa_bp = Blueprint('mfa', __name__, url_prefix='/mfa')

@mfa_bp.route('/setup', methods=['GET', 'POST'])
@login_required
def setup():
    user = g.current_user
    
    if user.mfa_enabled:
        flash('Multi-Factor Authentication is already enabled on your account.', 'info')
        return redirect(url_for('dashboard.index'))
        
    if request.method == 'POST':
        submitted_code = request.form.get('totp_code', '').strip()
        secret = session.get('temp_mfa_secret')
        
        if not secret:
            flash('Session timed out. Please try setting up MFA again.', 'danger')
            return redirect(url_for('mfa.setup'))
            
        if verify_totp_code(secret, submitted_code):
            user.mfa_secret = secret
            user.mfa_enabled = True
            db.session.commit()
            
            session.pop('temp_mfa_secret', None)
            session['mfa_verified'] = True
            
            # Generate initial recovery codes
            recovery_codes = generate_recovery_codes(user)
            session['new_recovery_codes'] = recovery_codes
            
            record_audit_log(
                event_type='MFA_ENABLED',
                status='SUCCESS',
                user_id=user.id,
                username=user.username,
                details='Google Authenticator TOTP 2FA successfully configured and enabled.'
            )
            
            flash('MFA enabled successfully! Please download and save your backup recovery codes.', 'success')
            return redirect(url_for('mfa.recovery_codes'))
        else:
            record_audit_log(
                event_type='MFA_SETUP_FAILED',
                status='WARNING',
                user_id=user.id,
                username=user.username,
                details='Failed TOTP verification code during MFA setup.'
            )
            flash('Invalid code! Ensure your phone clock is synced and enter the active 6-digit code.', 'danger')
            
    # Generate new temporary secret for setup
    temp_secret = generate_totp_secret()
    session['temp_mfa_secret'] = temp_secret
    
    totp_uri = get_totp_uri(temp_secret, user.username)
    qr_code_img = generate_qr_code_base64(totp_uri)
    
    return render_template(
        'mfa/setup.html',
        secret=temp_secret,
        qr_code_img=qr_code_img,
        totp_uri=totp_uri
    )


@mfa_bp.route('/recovery-codes', methods=['GET', 'POST'])
@login_required
@mfa_required
def recovery_codes():
    user = g.current_user
    
    if not user.mfa_enabled:
        flash('Please enable MFA first.', 'warning')
        return redirect(url_for('mfa.setup'))
        
    codes = session.pop('new_recovery_codes', None)
    
    if request.method == 'POST' or not codes:
        # Regenerate codes
        codes = generate_recovery_codes(user)
        record_audit_log(
            event_type='RECOVERY_CODES_REGENERATED',
            status='WARNING',
            user_id=user.id,
            username=user.username,
            details='User regenerated a new set of 8 single-use recovery codes.'
        )
        flash('New recovery codes generated. Old unused codes have been invalidated.', 'warning')
        
    return render_template('mfa/recovery_codes.html', codes=codes)


@mfa_bp.route('/download-codes')
@login_required
@mfa_required
def download_codes():
    user = g.current_user
    codes = generate_recovery_codes(user)
    
    content = f"SecureAuthX - Emergency Backup Recovery Codes\n"
    content += f"Account: {user.username} ({user.email})\n"
    content += f"Generated At: {user.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
    content += f"----------------------------------------------------\n\n"
    content += "Each code can only be used ONCE to log into your account if you lose access to your Authenticator app.\n\n"
    for i, code in enumerate(codes, 1):
        content += f"{i}. {code}\n"
    content += f"\n----------------------------------------------------\n"
    content += "Store these codes in a safe password manager or encrypted file."
    
    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-disposition": "attachment; filename=secureauthx_recovery_codes.txt"}
    )


@mfa_bp.route('/disable', methods=['GET', 'POST'])
@login_required
@mfa_required
def disable():
    user = g.current_user
    
    if not user.mfa_enabled:
        flash('MFA is currently disabled on your account.', 'info')
        return redirect(url_for('dashboard.index'))
        
    if request.method == 'POST':
        password = request.form.get('password', '')
        
        if not check_password(password, user.password_hash):
            record_audit_log(
                event_type='MFA_DISABLE_FAILED',
                status='WARNING',
                user_id=user.id,
                username=user.username,
                details='Invalid password provided when attempting to disable MFA.'
            )
            flash('Invalid password. MFA remains active.', 'danger')
            return render_template('mfa/disable.html')
            
        user.mfa_enabled = False
        user.mfa_secret = None
        db.session.commit()
        
        record_audit_log(
            event_type='MFA_DISABLED',
            status='WARNING',
            user_id=user.id,
            username=user.username,
            details='User disabled Multi-Factor Authentication.'
        )
        
        flash('Multi-Factor Authentication has been disabled for your account.', 'warning')
        return redirect(url_for('dashboard.index'))
        
    return render_template('mfa/disable.html')
