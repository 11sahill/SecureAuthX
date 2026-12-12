import os
import tempfile
import unittest
import pyotp
from datetime import datetime, timedelta, timezone
from app import create_app
from app.models import db, User
from app.utils.security import hash_password
from seed import seed_database


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AuthTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['MAX_FAILED_LOGIN_ATTEMPTS'] = 5
        self.client = self.app.test_client()
        with self.app.app_context():
            db.create_all()
            seed_database()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def test_root_redirect(self):
        res = self.client.get('/')
        self.assertEqual(res.status_code, 302)
        self.assertIn('/login', res.location)

        with self.app.app_context():
            user = User.query.filter_by(username='cyber_user').first()
            user_id = user.id

        with self.client.session_transaction() as sess:
            sess['user_id'] = user_id
            sess['mfa_verified'] = True

        res2 = self.client.get('/')
        self.assertEqual(res2.status_code, 302)
        self.assertIn('/dashboard', res2.location)

    def test_register_success(self):
        res = self.client.post('/register', data={
            'username': 'newuser',
            'email': 'newuser@secureauthx.io',
            'password': 'Password@123',
            'confirm_password': 'Password@123'
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Registration successful', res.data)

        with self.app.app_context():
            user = User.query.filter_by(username='newuser').first()
            self.assertIsNotNone(user)
            self.assertFalse(user.is_verified)
            self.assertIsNotNone(user.verification_token)

    def test_register_validation_failures(self):
        res = self.client.post('/register', data={
            'username': 'shortpwd',
            'email': 'short@secureauthx.io',
            'password': '123',
            'confirm_password': '123'
        })
        self.assertIn(b'at least 8 characters', res.data)

        res = self.client.post('/register', data={
            'username': 'mismatch',
            'email': 'mismatch@secureauthx.io',
            'password': 'Password@123',
            'confirm_password': 'Password@999'
        })
        self.assertIn(b'Passwords do not match', res.data)

        res = self.client.post('/register', data={
            'username': 'dupeuser',
            'email': 'user@secureauthx.io',
            'password': 'Password@123',
            'confirm_password': 'Password@123'
        })
        self.assertIn(b'Email address is already registered', res.data)

    def test_verify_email(self):
        with self.app.app_context():
            user = User(
                username='unverified',
                email='unverified@secureauthx.io',
                password_hash=hash_password('Password@123'),
                verification_token='token12345',
                verification_token_expiry=utcnow() + timedelta(hours=24)
            )
            db.session.add(user)
            db.session.commit()

        res = self.client.get('/verify-email/token12345', follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Email address verified successfully', res.data)

        with self.app.app_context():
            user = User.query.filter_by(username='unverified').first()
            self.assertTrue(user.is_verified)

    def test_user_and_auditor_login_direct_without_forced_email_otp(self):
        res = self.client.post('/login', data={
            'login_input': 'cyber_user',
            'password': 'User@123456'
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Welcome back, cyber_user', res.data)
        self.client.get('/logout')

        res_aud = self.client.post('/login', data={
            'login_input': 'auditor@secureauthx.io',
            'password': 'Auditor@123456'
        }, follow_redirects=True)
        self.assertEqual(res_aud.status_code, 200)
        self.assertIn(b'Welcome back, auditor', res_aud.data)

    def test_admin_login_uses_google_auth_and_blocks_pre_mfa_access(self):
        res_adm = self.client.post('/login', data={
            'login_input': 'admin@secureauthx.io',
            'password': 'Admin@123456',
            'remember': 'on',
        }, follow_redirects=False)
        self.assertEqual(res_adm.status_code, 302)
        self.assertIn('/mfa-verify', res_adm.location)

        # Direct access to dashboard or admin routes before 2FA is blocked
        for path in ('/dashboard', '/admin/', '/admin/users', '/admin/audit-logs'):
            blocked = self.client.get(path, follow_redirects=False)
            self.assertEqual(blocked.status_code, 302)
            self.assertIn('/mfa-verify', blocked.location)

        res_page = self.client.get('/mfa-verify')
        self.assertIn(b'get_otp.py', res_page.data)

        with self.app.app_context():
            secret = User.query.filter_by(username='admin').first().mfa_secret
        code = pyotp.TOTP(secret).now()
        res_ok = self.client.post('/mfa-verify', data={'totp_code': code}, follow_redirects=True)
        self.assertEqual(res_ok.status_code, 200)
        self.assertIn(b'Multi-factor authentication verified', res_ok.data)

    def test_login_failure_and_lockout(self):
        for _ in range(5):
            res = self.client.post('/login', data={
                'login_input': 'cyber_user',
                'password': 'WrongPassword123'
            })
            self.assertIn(b'Invalid credentials', res.data)

        res = self.client.post('/login', data={
            'login_input': 'cyber_user',
            'password': 'User@123456'
        })
        self.assertIn(b'Account is locked', res.data)

        with self.app.app_context():
            user = User.query.filter_by(username='cyber_user').first()
            self.assertTrue(user.is_locked)

    def test_forgot_and_reset_password(self):
        res = self.client.post('/forgot-password', data={
            'email': 'user@secureauthx.io'
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        with self.app.app_context():
            user = User.query.filter_by(email='user@secureauthx.io').first()
            self.assertIsNotNone(user.reset_password_token)
            reset_token = user.reset_password_token

        res = self.client.post(f'/reset-password/{reset_token}', data={
            'password': 'NewPassword@123',
            'confirm_password': 'NewPassword@123'
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Your password has been reset successfully', res.data)

    def test_logout(self):
        self.client.post('/login', data={
            'login_input': 'cyber_user',
            'password': 'User@123456'
        })
        res = self.client.get('/logout', follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'logged out securely', res.data)

    def test_case_insensitive_login_and_switch_from_pending_mfa(self):
        # Enter admin first -> pending MFA
        res_adm = self.client.post('/login', data={
            'login_input': 'ADMIN',
            'password': 'Admin@123456'
        }, follow_redirects=False)
        self.assertEqual(res_adm.status_code, 302)
        self.assertIn('/mfa-verify', res_adm.location)

        # Clicking "Back to Sign In" (?switch=1) must render login form, not trap in /mfa-verify
        res_switch = self.client.get('/login?switch=1', follow_redirects=False)
        self.assertEqual(res_switch.status_code, 200)
        self.assertIn(b'Welcome Back', res_switch.data)

        # Case-insensitive username login for auditor and cyber_user works directly
        res_aud = self.client.post('/login', data={
            'login_input': 'Auditor',
            'password': 'Auditor@123456'
        }, follow_redirects=True)
        self.assertEqual(res_aud.status_code, 200)
        self.assertIn(b'Welcome back, auditor', res_aud.data)

        self.client.get('/logout')
        res_usr = self.client.post('/login', data={
            'login_input': 'Cyber_User',
            'password': 'User@123456'
        }, follow_redirects=True)
        self.assertEqual(res_usr.status_code, 200)
        self.assertIn(b'Welcome back, cyber_user', res_usr.data)

    def test_wsgi_autoseed_on_empty_database(self):
        from app.config import Config
        fd, db_path = tempfile.mkstemp(suffix='.db')
        os.close(fd)
        try:
            class FreshConfig(Config):
                SQLALCHEMY_DATABASE_URI = f'sqlite:///{db_path}'
                TESTING = False
                WTF_CSRF_ENABLED = False

            fresh_app = create_app(FreshConfig)
            client = fresh_app.test_client()
            res = client.post('/login', data={
                'login_input': 'cyber_user',
                'password': 'User@123456'
            }, follow_redirects=False)
            self.assertEqual(res.status_code, 302)
            self.assertIn('/dashboard', res.location)
            with fresh_app.app_context():
                db.session.remove()
                db.engine.dispose()
        finally:
            if os.path.exists(db_path):
                os.remove(db_path)


if __name__ == '__main__':
    unittest.main()
