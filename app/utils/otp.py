import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from flask import current_app
from app.models import db, LoginOTP
from app.utils.email import send_otp_email


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _hash_otp(user_id: str, code: str) -> str:
    secret = current_app.config['SECRET_KEY'].encode('utf-8')
    message = f"{user_id}:{code}".encode('utf-8')
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def get_resend_cooldown_remaining(user_id: str) -> int:
    """Returns seconds remaining before another OTP can be issued for this user."""
    cooldown = int(current_app.config.get('OTP_RESEND_COOLDOWN_SECONDS', 30))
    latest = LoginOTP.query.filter_by(user_id=user_id, purpose='LOGIN')\
        .order_by(LoginOTP.created_at.desc(), LoginOTP.id.desc()).first()
    if not latest:
        return 0
    elapsed = (utcnow() - latest.created_at).total_seconds()
    remaining = int(cooldown - elapsed)
    return max(0, remaining)


def issue_login_otp(user, enforce_cooldown=False):
    """Generates a single-use expiring 6-digit login OTP and delivers it via email."""
    if enforce_cooldown:
        remaining = get_resend_cooldown_remaining(user.id)
        if remaining > 0:
            return False, remaining, None

    # Invalidate any previous unused OTPs for this user
    LoginOTP.query.filter_by(user_id=user.id, purpose='LOGIN', is_used=False)\
        .update({'is_used': True}, synchronize_session=False)

    expiry_minutes = int(current_app.config.get('OTP_EXPIRY_MINUTES', 5))
    code = f"{secrets.randbelow(900000) + 100000}"

    otp_row = LoginOTP(
        user_id=user.id,
        otp_hash=_hash_otp(user.id, code),
        purpose='LOGIN',
        attempts=0,
        is_used=False,
        expires_at=utcnow() + timedelta(minutes=expiry_minutes),
        created_at=utcnow(),
    )
    db.session.add(otp_row)
    db.session.commit()

    send_otp_email(user, code, expiry_minutes=expiry_minutes)
    return True, 0, code


def verify_login_otp(user, submitted_code: str):
    """Verifies a login OTP against expiry, attempt limits, and single-use constraints."""
    clean_code = (submitted_code or '').replace(' ', '').replace('-', '').strip()
    if not clean_code or not clean_code.isdigit() or len(clean_code) != 6:
        return False, 'Please enter a valid 6-digit OTP.'

    max_attempts = int(current_app.config.get('OTP_MAX_ATTEMPTS', 5))
    otp_row = LoginOTP.query.filter_by(user_id=user.id, purpose='LOGIN', is_used=False)\
        .order_by(LoginOTP.created_at.desc(), LoginOTP.id.desc()).first()

    if not otp_row:
        return False, 'No active OTP found. Please request a new OTP.'

    if otp_row.expires_at < utcnow():
        otp_row.is_used = True
        db.session.commit()
        return False, 'OTP has expired. Please request a new code.'

    if otp_row.attempts >= max_attempts:
        otp_row.is_used = True
        db.session.commit()
        return False, 'Maximum OTP verification attempts exceeded. Please request a new OTP.'

    expected_hash = otp_row.otp_hash
    actual_hash = _hash_otp(user.id, clean_code)

    if not hmac.compare_digest(expected_hash, actual_hash):
        otp_row.attempts += 1
        if otp_row.attempts >= max_attempts:
            otp_row.is_used = True
            db.session.commit()
            return False, 'Maximum OTP verification attempts exceeded. Please request a new OTP.'
        remaining_attempts = max_attempts - otp_row.attempts
        db.session.commit()
        return False, f'Invalid OTP code. {remaining_attempts} attempt(s) remaining.'

    otp_row.is_used = True
    db.session.commit()
    return True, None


def verify_admin_totp_otp(user, submitted_code: str, attempt_count: int = 0):
    """Verifies 6-digit TOTP OTP (from Authenticator or VS Code get_otp.py) with replay protection."""
    from app.utils.mfa import verify_totp_code

    clean_code = (submitted_code or '').replace(' ', '').replace('-', '').strip()
    if not clean_code or not clean_code.isdigit() or len(clean_code) != 6:
        return False, 'Please enter a valid 6-digit OTP.', attempt_count

    max_attempts = int(current_app.config.get('OTP_MAX_ATTEMPTS', 5))
    if attempt_count >= max_attempts:
        return False, 'Maximum OTP verification attempts exceeded. Please sign in again.', attempt_count

    if not user.mfa_secret or not verify_totp_code(user.mfa_secret, clean_code):
        new_attempts = attempt_count + 1
        if new_attempts >= max_attempts:
            return False, 'Maximum OTP verification attempts exceeded. Please sign in again.', new_attempts
        remaining = max_attempts - new_attempts
        return False, f'Invalid OTP code. {remaining} attempt(s) remaining.', new_attempts

    # Prevent reuse of the same 6-digit TOTP code within its active window
    code_digest = _hash_otp(user.id, clean_code)
    recent_cutoff = utcnow() - timedelta(minutes=3)
    already_used = LoginOTP.query.filter(
        LoginOTP.user_id == user.id,
        LoginOTP.purpose == 'ADMIN_TOTP_USED',
        LoginOTP.otp_hash == code_digest,
        LoginOTP.is_used == True,
        LoginOTP.created_at >= recent_cutoff,
    ).first()
    if already_used:
        return False, 'This OTP code has already been used. Please wait for the next code.', attempt_count

    used_entry = LoginOTP(
        user_id=user.id,
        otp_hash=code_digest,
        purpose='ADMIN_TOTP_USED',
        attempts=attempt_count,
        is_used=True,
        expires_at=utcnow() + timedelta(minutes=5),
        created_at=utcnow(),
    )
    db.session.add(used_entry)
    db.session.commit()
    return True, None, attempt_count
