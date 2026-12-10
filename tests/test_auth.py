import unittest
from datetime import datetime, timedelta, timezone
from app import create_app
from app.models import db, User, Role, UserSession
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
        # Unauthenticated access to / -> redirect to login
        res = self.client.get('/')
        self.assertEqual(res.status_code, 302)
        self.assertIn('/login', res.location)

        # Authenticated access to / -> redirect to dashboard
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
        # Short password
        res = self.client.post('/register', data={
            'username': 'shortpwd',
            'email': 'short@secureauthx.io',
            'password': '123',
            'confirm_password': '123'
        })
        self.assertIn(b'at least 8 characters', res.data)

        # Mismatched passwords
        res = self.client.post('/register', data={
            'username': 'mismatch',
            'email': 'mismatch@secureauthx.io',
            'password': 'Password@123',
            'confirm_password': 'Password@999'
        })
        self.assertIn(b'Passwords do not match', res.data)

        # Duplicate email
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

    def test_login_success(self):
        res = self.client.post('/login', data={
            'login_input': 'cyber_user',
            'password': 'User@123456'
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Welcome back, cyber_user', res.data)

    def test_login_failure_and_lockout(self):
        # 5 failed login attempts trigger account lockout
        for i in range(5):
            res = self.client.post('/login', data={
                'login_input': 'cyber_user',
                'password': 'WrongPassword123'
            })
            self.assertIn(b'Invalid credentials', res.data)

        # 6th attempt should show account locked message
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

        # Reset password using token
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

if __name__ == '__main__':
    unittest.main()
