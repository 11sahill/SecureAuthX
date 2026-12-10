import unittest
from app import create_app
from app.models import db, User
from seed import seed_database

class APITestCase(unittest.TestCase):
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

    def test_health_endpoint(self):
        res = self.client.get('/api/v1/health')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data['status'], 'healthy')
        self.assertIn('SecureAuthX', data['service'])

    def test_api_login_success(self):
        res = self.client.post('/api/v1/auth/login', json={
            'username': 'admin@secureauthx.io',
            'password': 'Admin@123456'
        })
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn('access_token', data)
        self.assertIn('refresh_token', data)
        self.assertEqual(data['token_type'], 'Bearer')
        self.assertEqual(data['user']['username'], 'admin')

    def test_api_login_failure(self):
        res = self.client.post('/api/v1/auth/login', json={
            'username': 'admin@secureauthx.io',
            'password': 'WrongPassword'
        })
        self.assertEqual(res.status_code, 401)
        self.assertIn('Invalid credentials', res.get_json()['error'])

    def test_api_protected_profile(self):
        # Login to get token
        res_login = self.client.post('/api/v1/auth/login', json={
            'username': 'cyber_user',
            'password': 'User@123456'
        })
        token = res_login.get_json()['access_token']

        # Request without header fails
        res_no_auth = self.client.get('/api/v1/user/profile')
        self.assertEqual(res_no_auth.status_code, 401)

        # Request with Bearer token succeeds
        headers = {'Authorization': f'Bearer {token}'}
        res_profile = self.client.get('/api/v1/user/profile', headers=headers)
        self.assertEqual(res_profile.status_code, 200)
        self.assertEqual(res_profile.get_json()['user']['username'], 'cyber_user')

    def test_api_audit_logs_rbac(self):
        # User token
        res_user_login = self.client.post('/api/v1/auth/login', json={
            'username': 'cyber_user',
            'password': 'User@123456'
        })
        user_token = res_user_login.get_json()['access_token']

        res_forbidden = self.client.get('/api/v1/audit-logs', headers={'Authorization': f'Bearer {user_token}'})
        self.assertEqual(res_forbidden.status_code, 403)

        # Admin token
        res_admin_login = self.client.post('/api/v1/auth/login', json={
            'username': 'admin@secureauthx.io',
            'password': 'Admin@123456'
        })
        admin_token = res_admin_login.get_json()['access_token']

        res_logs = self.client.get('/api/v1/audit-logs', headers={'Authorization': f'Bearer {admin_token}'})
        self.assertEqual(res_logs.status_code, 200)
        self.assertIn('logs', res_logs.get_json())

if __name__ == '__main__':
    unittest.main()
