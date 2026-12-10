import pyotp
import qrcode
import io
import base64
import secrets
from datetime import datetime, timezone
from app.models import db, User, RecoveryCode
from app.utils.security import hash_password, check_password

def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)

def generate_totp_secret() -> str:
    """Generates a random 32-character Base32 secret for TOTP MFA."""
    return pyotp.random_base32()

def get_totp_uri(secret: str, username: str, issuer_name="SecureAuthX") -> str:
    """Creates otpauth:// URI string for Google Authenticator (standard 30s interval)."""
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=username, issuer_name=issuer_name)

def generate_qr_code_base64(otpauth_uri: str) -> str:
    """Generates a Base64-encoded PNG data URI for rendering in <img> tag."""
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3
    )
    qr.add_data(otpauth_uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="#00F2FE", back_color="#0B0F19")
    buf = io.BytesIO()
    img.save(buf, 'PNG')
    buf.seek(0)
    
    base64_img = base64.b64encode(buf.getvalue()).decode('utf-8')
    return f"data:image/png;base64,{base64_img}"

def verify_totp_code(secret: str, code: str) -> bool:
    """Verifies 6-digit TOTP code allowing a 120-second (valid_window=3) tolerance window."""
    if not secret or not code:
        return False
    clean_code = str(code).replace(' ', '').replace('-', '').replace('\t', '').strip()
    if not clean_code or not clean_code.isdigit():
        return False
    totp = pyotp.TOTP(secret)
    return totp.verify(clean_code, valid_window=3)

def generate_recovery_codes(user: User, count=8) -> list:
    """Generates 8 single-use 8-character recovery codes and stores hashed versions."""
    # Remove old codes
    RecoveryCode.query.filter_by(user_id=user.id).delete()
    
    raw_codes = []
    for _ in range(count):
        code = secrets.token_hex(4).upper()  # 8 hex characters e.g. 'A1B2C3D4'
        raw_codes.append(code)
        
        hashed = hash_password(code)
        rec_obj = RecoveryCode(
            user_id=user.id,
            code_hash=hashed,
            is_used=False,
            created_at=utcnow()
        )
        db.session.add(rec_obj)
        
    db.session.commit()
    return raw_codes

def verify_and_consume_recovery_code(user: User, code: str) -> bool:
    """Checks input recovery code against user's active hashed codes."""
    if not code:
        return False
        
    clean_code = code.strip().upper()
    active_codes = RecoveryCode.query.filter_by(user_id=user.id, is_used=False).all()
    
    for rec in active_codes:
        if check_password(clean_code, rec.code_hash):
            rec.is_used = True
            rec.used_at = utcnow()
            db.session.commit()
            return True
            
    return False
