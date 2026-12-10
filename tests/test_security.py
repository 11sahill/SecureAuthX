import unittest
from app import create_app
from app.models import db, User, AuditLog
from app.utils.security import (
    hash_password, check_password, generate_jwt_token, decode_jwt_token,
    calculate_risk_score, record_audit_log
)
from seed import seed_database

class SecurityUtilsTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
        self.client = self.app.test_client()
        with self.app.app_context():
            db.create_all()
            seed_database()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.drop_all()

    def test_bcrypt_hashing(self):
        pwd = "ComplexPassword@2026!"
        hashed = hash_password(pwd)
        self.assertTrue(check_password(pwd, hashed))
        self.assertFalse(check_password("WrongPassword", hashed))

    def test_jwt_encoding_decoding(self):
        with self.app.app_context():
            token = generate_jwt_token('user-uuid-12345', token_type='access')
            self.assertIsNotNone(token)

            payload = decode_jwt_token(token)
            self.assertIsNotNone(payload)
            self.assertEqual(payload['sub'], 'user-uuid-12345')
            self.assertEqual(payload['type'], 'access')

            # Invalid token
            self.assertIsNone(decode_jwt_token('invalid.jwt.token'))

    def test_risk_score_calculation(self):
        with self.app.app_context():
            user = User.query.filter_by(username='cyber_user').first()
            user.last_login_ip = '10.0.0.1'
            user.is_verified = False
            user.mfa_enabled = False
            user.failed_login_attempts = 2

            score = calculate_risk_score(user, ip_address='192.168.1.100', user_agent='Mozilla/5.0')
            # 30 (new IP) + 20 (unverified) + 30 (2 failed attempts) + 25 (mfa disabled) = 105 -> capped at 100
            self.assertEqual(score, 100)

    def test_record_audit_log(self):
        with self.app.app_context():
            record_audit_log(
                event_type='TEST_EVENT',
                status='CRITICAL',
                username='test_user',
                details='Security test audit entry.',
                risk_score=90
            )

            log = AuditLog.query.filter_by(event_type='TEST_EVENT').first()
            self.assertIsNotNone(log)
            self.assertEqual(log.status, 'CRITICAL')
            self.assertEqual(log.risk_score, 90)

if __name__ == '__main__':
    unittest.main()
