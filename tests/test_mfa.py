import unittest
import pyotp
from app import create_app
from app.models import db, User, RecoveryCode
from app.utils.mfa import (
    generate_totp_secret, get_totp_uri, generate_qr_code_base64,
    verify_totp_code, generate_recovery_codes, verify_and_consume_recovery_code
)
from seed import seed_database

class MFATestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        with self.app.app_context():
            db.create_all()
            seed_database()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def test_totp_generation_and_verification(self):
        secret = generate_totp_secret()
        self.assertEqual(len(secret), 32)

        uri = get_totp_uri(secret, 'testuser')
        self.assertTrue(uri.startswith('otpauth://totp/'))

        qr_b64 = generate_qr_code_base64(uri)
        self.assertTrue(qr_b64.startswith('data:image/png;base64,'))

        # Generate valid active code
        totp = pyotp.TOTP(secret)
        current_code = totp.now()
        self.assertTrue(verify_totp_code(secret, current_code))
        self.assertFalse(verify_totp_code(secret, '000000'))

    def test_recovery_codes_generation_and_consumption(self):
        with self.app.app_context():
            user = User.query.filter_by(username='cyber_user').first()
            raw_codes = generate_recovery_codes(user, count=8)
            self.assertEqual(len(raw_codes), 8)

            first_code = raw_codes[0]
            # Valid code verification consumes it
            self.assertTrue(verify_and_consume_recovery_code(user, first_code))

            # Code cannot be re-used (single use)
            self.assertFalse(verify_and_consume_recovery_code(user, first_code))

    def test_mfa_setup_route(self):
        with self.app.app_context():
            user = User.query.filter_by(username='cyber_user').first()
            user_id = user.id

        with self.client.session_transaction() as sess:
            sess['user_id'] = user_id
            sess['mfa_verified'] = True

        # GET setup page generates temp secret
        res = self.client.get('/mfa/setup')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Setup Google Authenticator 2FA', res.data)

        with self.client.session_transaction() as sess:
            temp_secret = sess.get('temp_mfa_secret')
            self.assertIsNotNone(temp_secret)

        # POST valid code completes setup
        totp = pyotp.TOTP(temp_secret)
        code = totp.now()

        res2 = self.client.post('/mfa/setup', data={'totp_code': code}, follow_redirects=True)
        self.assertEqual(res2.status_code, 200)
        self.assertIn(b'Emergency Backup Recovery Codes', res2.data)

        with self.app.app_context():
            updated_user = db.session.get(User, user_id)
            self.assertTrue(updated_user.mfa_enabled)

    def test_mfa_login_challenge(self):
        with self.app.app_context():
            admin = User.query.filter_by(username='admin').first()
            admin_id = admin.id
            secret = admin.mfa_secret

        with self.client.session_transaction() as sess:
            sess['user_id'] = admin_id
            sess['mfa_pending'] = True
            sess['mfa_verified'] = False

        res = self.client.get('/mfa-verify')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'2FA Authentication', res.data)

        # Submit valid TOTP
        totp = pyotp.TOTP(secret)
        code = totp.now()

        res2 = self.client.post('/mfa-verify', data={'totp_code': code}, follow_redirects=True)
        self.assertEqual(res2.status_code, 200)
        self.assertIn(b'Multi-factor authentication verified', res2.data)

    def test_mfa_disable_route(self):
        with self.app.app_context():
            admin = User.query.filter_by(username='admin').first()
            admin_id = admin.id

        with self.client.session_transaction() as sess:
            sess['user_id'] = admin_id
            sess['mfa_verified'] = True

        res = self.client.post('/mfa/disable', data={'password': 'Admin@123456'}, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Multi-Factor Authentication has been disabled', res.data)

        with self.app.app_context():
            admin = db.session.get(User, admin_id)
            self.assertFalse(admin.mfa_enabled)

if __name__ == '__main__':
    unittest.main()
