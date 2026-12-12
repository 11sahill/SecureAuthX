from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy
import uuid


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


db = SQLAlchemy()


class Role(db.Model):
    __tablename__ = 'roles'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(32), unique=True, nullable=False)  # ADMIN, AUDITOR, USER
    description = db.Column(db.String(255), nullable=True)

    users = db.relationship('User', backref='role', lazy='dynamic')

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def __repr__(self):
        return f'<Role {self.name}>'


class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)

    role_id = db.Column(db.Integer, db.ForeignKey('roles.id'), nullable=False, default=3)

    is_active = db.Column(db.Boolean, default=True)
    is_verified = db.Column(db.Boolean, default=False)
    verification_token = db.Column(db.String(128), nullable=True)
    verification_token_expiry = db.Column(db.DateTime, nullable=True)

    reset_password_token = db.Column(db.String(128), nullable=True)
    reset_password_expiry = db.Column(db.DateTime, nullable=True)

    # Account Lockout fields
    failed_login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    # MFA fields
    mfa_enabled = db.Column(db.Boolean, default=False)
    mfa_secret = db.Column(db.String(32), nullable=True)  # Base32 TOTP Secret

    # Risk & Audit Info
    risk_score = db.Column(db.Integer, default=0)  # 0 to 100
    created_at = db.Column(db.DateTime, default=utcnow)
    last_login_at = db.Column(db.DateTime, nullable=True)
    last_login_ip = db.Column(db.String(45), nullable=True)

    # Relationships
    sessions = db.relationship('UserSession', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    recovery_codes = db.relationship('RecoveryCode', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    login_otps = db.relationship('LoginOTP', backref='user', lazy='dynamic', cascade='all, delete-orphan')

    ROLE_DISPLAY_MAP = {
        'cyber_user': 'USER',
        'auditor': 'AUDITOR',
        'admin': 'ADMIN',
    }

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    @property
    def display_role(self):
        if self.role and self.role.name:
            return self.role.name.upper()
        return self.ROLE_DISPLAY_MAP.get((self.username or '').lower(), 'USER')

    @property
    def is_locked(self):
        if self.locked_until and self.locked_until > utcnow():
            return True
        return False

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.display_role,
            'is_active': self.is_active,
            'is_verified': self.is_verified,
            'is_locked': self.is_locked,
            'locked_until': self.locked_until.isoformat() if self.locked_until else None,
            'mfa_enabled': self.mfa_enabled,
            'risk_score': self.risk_score,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'last_login_at': self.last_login_at.isoformat() if self.last_login_at else None,
            'last_login_ip': self.last_login_ip
        }

    def __repr__(self):
        return f'<User {self.username}>'


class UserSession(db.Model):
    __tablename__ = 'user_sessions'

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    session_token = db.Column(db.String(255), unique=True, nullable=False, index=True)
    user_id = db.Column(db.String(36), db.ForeignKey('users.id'), nullable=False)

    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    device_info = db.Column(db.String(128), nullable=True)

    created_at = db.Column(db.DateTime, default=utcnow)
    last_activity = db.Column(db.DateTime, default=utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    is_active = db.Column(db.Boolean, default=True)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'ip_address': self.ip_address,
            'user_agent': self.user_agent,
            'device_info': self.device_info,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'last_activity': self.last_activity.isoformat() if self.last_activity else None,
            'is_active': self.is_active
        }


class RecoveryCode(db.Model):
    __tablename__ = 'recovery_codes'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.String(36), db.ForeignKey('users.id'), nullable=False)
    code_hash = db.Column(db.String(255), nullable=False)
    is_used = db.Column(db.Boolean, default=False)
    used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=utcnow)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)


class LoginOTP(db.Model):
    __tablename__ = 'login_otps'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.String(36), db.ForeignKey('users.id'), nullable=False, index=True)
    otp_hash = db.Column(db.String(128), nullable=False)
    purpose = db.Column(db.String(32), nullable=False, default='LOGIN')
    attempts = db.Column(db.Integer, default=0, nullable=False)
    is_used = db.Column(db.Boolean, default=False, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=utcnow, index=True)
    event_type = db.Column(db.String(64), nullable=False, index=True)

    user_id = db.Column(db.String(36), nullable=True)
    username = db.Column(db.String(64), nullable=True)
    target_user = db.Column(db.String(64), nullable=True)

    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(20), nullable=False, default='INFO')
    details = db.Column(db.Text, nullable=True)
    risk_score = db.Column(db.Integer, default=0)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'event_type': self.event_type,
            'user_id': self.user_id,
            'username': self.username or 'Anonymous',
            'target_user': self.target_user,
            'ip_address': self.ip_address,
            'user_agent': self.user_agent,
            'status': self.status,
            'details': self.details,
            'risk_score': self.risk_score
        }


class LoginHistory(db.Model):
    __tablename__ = 'login_history'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.String(36), db.ForeignKey('users.id'), nullable=True)
    username = db.Column(db.String(64), nullable=False)
    timestamp = db.Column(db.DateTime, default=utcnow, index=True)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(20), nullable=False)  # SUCCESS, FAILED, LOCKED
    failure_reason = db.Column(db.String(128), nullable=True)

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
