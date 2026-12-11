import unittest
from datetime import datetime, timedelta, timezone
from app import create_app
from app.models import db, User, UserSession
from app.utils.security import check_password
from seed import seed_database


class DashboardTestCase(unittest.TestCase):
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

    def _login_user(self):
        return self.client.post('/login', data={
            'login_input': 'cyber_user',
            'password': 'User@123456',
        }, follow_redirects=True)

    def test_security_settings_view_and_recommendations(self):
        self._login_user()
        res = self.client.get('/dashboard/security')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Security Settings', res.data)
        self.assertIn(b'Enable Two-Factor Authentication', res.data)
        self.assertIn(b'Login Activity History', res.data)
        self.assertIn(b'Security Event History', res.data)

    def test_security_settings_password_change_validation_and_success(self):
        self._login_user()

        res_bad = self.client.post('/dashboard/security', data={
            'action': 'change_password',
            'current_password': 'WrongPassword!',
            'new_password': 'NewStrong@999',
            'confirm_password': 'NewStrong@999',
        }, follow_redirects=True)
        self.assertIn(b'Current password is incorrect', res_bad.data)

        res_short = self.client.post('/dashboard/security', data={
            'action': 'change_password',
            'current_password': 'User@123456',
            'new_password': 'short',
            'confirm_password': 'short',
        }, follow_redirects=True)
        self.assertIn(b'at least 8 characters', res_short.data)

        res_ok = self.client.post('/dashboard/security', data={
            'action': 'change_password',
            'current_password': 'User@123456',
            'new_password': 'NewStrong@999',
            'confirm_password': 'NewStrong@999',
        }, follow_redirects=True)
        self.assertIn(b'Password changed successfully', res_ok.data)

        with self.app.app_context():
            user = User.query.filter_by(username='cyber_user').first()
            self.assertTrue(check_password('NewStrong@999', user.password_hash))

    def test_profile_update_and_session_revocation(self):
        self._login_user()
        res_prof = self.client.post('/dashboard/profile', data={
            'action': 'update_profile',
            'username': 'cyber_analyst',
        }, follow_redirects=True)
        self.assertIn(b'Profile updated successfully', res_prof.data)

        with self.app.app_context():
            user = User.query.filter_by(username='cyber_analyst').first()
            self.assertIsNotNone(user)
            extra = UserSession(
                session_token='extra-token-123',
                user_id=user.id,
                ip_address='198.51.100.77',
                user_agent='TestBrowser/1.0',
                device_info='Test Device',
                expires_at=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=7),
                is_active=True,
            )
            db.session.add(extra)
            db.session.commit()

        res_sess = self.client.get('/dashboard/sessions')
        self.assertEqual(res_sess.status_code, 200)
        self.assertIn(b'198.51.100.77', res_sess.data)

        res_revoke = self.client.post('/dashboard/sessions', data={
            'action': 'revoke_others',
        }, follow_redirects=True)
        self.assertIn(b'All other active sessions terminated', res_revoke.data)


if __name__ == '__main__':
    unittest.main()
