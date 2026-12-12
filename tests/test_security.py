import unittest
from app import create_app
from app.models import db, User, AuditLog
from app.utils.security import (
    hash_password, check_password, generate_jwt_token, decode_jwt_token,
    calculate_risk_score, record_audit_log, parse_device_info, get_client_ip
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
            token = generate_jwt_token('user-uuid-12345', token_type='access', extra_claims={'otp_verified': True})
            self.assertIsNotNone(token)

            payload = decode_jwt_token(token)
            self.assertIsNotNone(payload)
            self.assertEqual(payload['sub'], 'user-uuid-12345')
            self.assertEqual(payload['type'], 'access')
            self.assertTrue(payload['otp_verified'])

            self.assertIsNone(decode_jwt_token('invalid.jwt.token'))

    def test_trusted_proxy_ip_resolution_and_spoof_prevention(self):
        with self.app.app_context():
            initial_count = AuditLog.query.filter_by(event_type='API_LOGIN_SUCCESS').count()

        # Trusted Render/internal proxy IP honors rightmost client hop (IPv4 & IPv6) via WSGI TrustedProxyMiddleware
        self.client.post(
            '/api/v1/auth/login',
            json={'username': 'cyber_user', 'password': 'User@123456'},
            environ_base={'REMOTE_ADDR': '10.10.0.4', 'HTTP_X_FORWARDED_FOR': '198.51.100.1, 203.0.113.77'},
        )
        self.client.post(
            '/api/v1/auth/login',
            json={'username': 'auditor', 'password': 'Auditor@123456'},
            environ_base={'REMOTE_ADDR': '10.10.0.4', 'HTTP_X_FORWARDED_FOR': '2001:db8::42'},
        )
        # Untrusted direct peer spoofing X-Forwarded-For is ignored
        self.client.post(
            '/api/v1/auth/login',
            json={'username': 'admin', 'password': 'Admin@123456'},
            environ_base={'REMOTE_ADDR': '198.51.100.9', 'HTTP_X_FORWARDED_FOR': '1.1.1.1'},
        )

        with self.app.app_context():
            logs = AuditLog.query.filter_by(event_type='API_LOGIN_SUCCESS').order_by(AuditLog.id.asc()).all()
            self.assertEqual(len(logs), initial_count + 3)
            self.assertEqual([l.ip_address for l in logs[-3:]], ['203.0.113.77', '2001:db8::42', '198.51.100.9'])

        # Outside request context never pretends 127.0.0.1
        with self.app.app_context():
            self.assertIsNone(get_client_ip())

    def test_device_and_browser_parsing(self):
        edge = parse_device_info('Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0.0.0 Safari/537.36 Edg/128.0.0.0')
        self.assertEqual(edge['device_type'], 'Desktop')
        self.assertEqual(edge['os'], 'Windows')
        self.assertEqual(edge['browser'], 'Edge')

        mobile = parse_device_info('Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/126.0.0.0 Mobile Safari/537.36')
        self.assertEqual(mobile['device_type'], 'Mobile')
        self.assertEqual(mobile['os'], 'Android')
        self.assertEqual(mobile['browser'], 'Chrome')

        ipad = parse_device_info('Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Version/17.5 Mobile/15E148 Safari/604.1')
        self.assertEqual(ipad['device_type'], 'Tablet')
        self.assertEqual(ipad['os'], 'iOS')
        self.assertEqual(ipad['browser'], 'Safari')

        mac_ff = parse_device_info('Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:128.0) Gecko/20100101 Firefox/128.0')
        self.assertEqual(mac_ff['device_type'], 'Desktop')
        self.assertEqual(mac_ff['os'], 'macOS')
        self.assertEqual(mac_ff['browser'], 'Firefox')

        unknown = parse_device_info('')
        self.assertEqual(unknown['device_type'], 'Unknown')
        self.assertEqual(unknown['os'], 'Unknown')
        self.assertEqual(unknown['browser'], 'Unknown')

    def test_risk_score_calculation(self):
        with self.app.app_context():
            user = User.query.filter_by(username='cyber_user').first()
            user.last_login_ip = '10.0.0.1'
            user.is_verified = False
            user.mfa_enabled = False
            user.failed_login_attempts = 2

            score = calculate_risk_score(user, ip_address='192.168.1.100', user_agent='Mozilla/5.0')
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
            self.assertIsNone(log.ip_address)


if __name__ == '__main__':
    unittest.main()
