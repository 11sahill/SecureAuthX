import pyotp
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from flask import has_app_context
from app import create_app
from app.models import db, Role, User, AuditLog, LoginHistory
from app.utils.security import hash_password


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def seed_database():
    ctx = nullcontext() if has_app_context() else create_app().app_context()
    with ctx:
        print("[+] Creating database schema...")
        db.create_all()

        # Seed Roles
        roles_data = [
            ('ADMIN', 'Full Administrative System Control & Security Management'),
            ('AUDITOR', 'Read-Only Security Telemetry & Audit Log Inspection'),
            ('USER', 'Standard Platform Access with Multi-Factor Authentication')
        ]
        
        roles_dict = {}
        for r_name, r_desc in roles_data:
            role = Role.query.filter_by(name=r_name).first()
            if not role:
                role = Role(name=r_name, description=r_desc)
                db.session.add(role)
                db.session.flush()
            roles_dict[r_name] = role
        db.session.commit()

        # Seed Accounts
        users_seed = [
            {
                'username': 'admin',
                'email': 'admin@secureauthx.io',
                'password': 'Admin@123456',
                'role': roles_dict['ADMIN'],
                'mfa_enabled': True,
                'mfa_secret': 'JBSWY3DPEHPK3PXP',
                'is_verified': True
            },
            {
                'username': 'auditor',
                'email': 'auditor@secureauthx.io',
                'password': 'Auditor@123456',
                'role': roles_dict['AUDITOR'],
                'mfa_enabled': False,
                'is_verified': True
            },
            {
                'username': 'cyber_user',
                'email': 'user@secureauthx.io',
                'password': 'User@123456',
                'role': roles_dict['USER'],
                'mfa_enabled': False,
                'is_verified': True
            }
        ]

        created_users = {}
        for u in users_seed:
            user = User.query.filter(
                (User.username == u['username']) | (User.email == u['email'])
            ).first()
            if not user:
                user = User(
                    username=u['username'],
                    email=u['email'],
                    password_hash=hash_password(u['password']),
                    role_id=u['role'].id,
                    mfa_enabled=u.get('mfa_enabled', False),
                    mfa_secret=u.get('mfa_secret'),
                    is_verified=u.get('is_verified', True),
                    is_active=True
                )
                db.session.add(user)
                db.session.flush()
            else:
                user.username = u['username']
                user.email = u['email']
                user.password_hash = hash_password(u['password'])
                user.role_id = u['role'].id
                if not user.mfa_secret and u.get('mfa_secret'):
                    user.mfa_secret = u.get('mfa_secret')
                    user.mfa_enabled = u.get('mfa_enabled', False)
                user.failed_login_attempts = 0
                user.locked_until = None
                user.is_active = True
                user.is_verified = True
                db.session.flush()
            created_users[u['username']] = user
        db.session.commit()

        # Seed Telemetry Audit Logs & Login History
        print("[+] Seeding security telemetry & audit logs...")
        now = utcnow()
        
        sample_audits = [
            ('SYSTEM_INIT', 'SUCCESS', 'admin', 'System initialization and schema seed completed.', 0, now - timedelta(days=5)),
            ('USER_REGISTER', 'SUCCESS', 'admin', 'Superadmin account created.', 0, now - timedelta(days=5)),
            ('LOGIN_SUCCESS', 'SUCCESS', 'admin', 'Admin logged in from IP 192.168.1.10.', 10, now - timedelta(days=4)),
            ('MFA_ENABLED', 'SUCCESS', 'admin', 'TOTP MFA configured for admin user.', 0, now - timedelta(days=4)),
            ('LOGIN_FAILED', 'WARNING', 'cyber_user', 'Invalid password entered (Attempt 1).', 30, now - timedelta(days=2)),
            ('LOGIN_FAILED', 'WARNING', 'cyber_user', 'Invalid password entered (Attempt 2).', 45, now - timedelta(days=2)),
            ('ACCOUNT_LOCKOUT', 'CRITICAL', 'cyber_user', 'Account locked due to 5 consecutive failed attempts.', 85, now - timedelta(days=1)),
            ('ADMIN_UNLOCK_ACCOUNT', 'SUCCESS', 'admin', 'Admin unlocked user cyber_user.', 0, now - timedelta(hours=12)),
            ('RECOVERY_CODE_USED', 'WARNING', 'admin', 'Single-use backup code consumed for 2FA bypass.', 50, now - timedelta(hours=3)),
            ('API_LOGIN_SUCCESS', 'SUCCESS', 'admin', 'REST API JWT issued to external client.', 10, now - timedelta(minutes=30))
        ]

        for ev, st, un, det, risk, ts in sample_audits:
            u_obj = created_users.get(un)
            audit = AuditLog(
                event_type=ev,
                status=st,
                username=un,
                user_id=u_obj.id if u_obj else None,
                ip_address='192.168.1.50' if un == 'admin' else '203.0.113.195',
                user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/122.0.0.0',
                details=det,
                risk_score=risk,
                timestamp=ts
            )
            db.session.add(audit)
            
            # Login history
            if ev in ['LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKOUT']:
                lh = LoginHistory(
                    user_id=u_obj.id if u_obj else None,
                    username=un,
                    ip_address='192.168.1.50' if un == 'admin' else '203.0.113.195',
                    user_agent='Chrome/122.0.0.0',
                    status='SUCCESS' if ev == 'LOGIN_SUCCESS' else ('LOCKED' if ev == 'ACCOUNT_LOCKOUT' else 'FAILED'),
                    failure_reason=det if ev != 'LOGIN_SUCCESS' else None,
                    timestamp=ts
                )
                db.session.add(lh)
                
        db.session.commit()
        print("[OK] Database seeded successfully!")
        print("\nDefault Accounts:")
        print("  - Admin:   admin@secureauthx.io / Admin@123456")
        print("  - Auditor: auditor@secureauthx.io / Auditor@123456")
        print("  - User:    user@secureauthx.io / User@123456")

if __name__ == '__main__':
    seed_database()
