import unittest
from app import create_app
from app.models import db, User
from seed import seed_database


class AdminTestCase(unittest.TestCase):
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

    def test_admin_sidebar_features_visible_only_to_admin_and_auditor(self):
        with self.app.app_context():
            user_id = User.query.filter_by(username='cyber_user').first().id
            auditor_id = User.query.filter_by(username='auditor').first().id
            admin_id = User.query.filter_by(username='admin').first().id

        # Standard USER does not see admin sidebar links
        with self.client.session_transaction() as sess:
            sess['user_id'] = user_id
            sess['mfa_verified'] = True
        res_user = self.client.get('/dashboard')
        self.assertNotIn(b'Security Telemetry', res_user.data)
        self.assertNotIn(b'User Directory', res_user.data)
        self.assertNotIn(b'Audit Logs', res_user.data)

        # AUDITOR sees Security Telemetry and Audit Logs, not User Directory
        with self.client.session_transaction() as sess:
            sess.clear()
            sess['user_id'] = auditor_id
            sess['mfa_verified'] = True
        res_aud = self.client.get('/dashboard')
        self.assertIn(b'Security Telemetry', res_aud.data)
        self.assertIn(b'Audit Logs', res_aud.data)
        self.assertNotIn(b'User Directory', res_aud.data)

        # ADMIN sees all three items in sidebar
        with self.client.session_transaction() as sess:
            sess.clear()
            sess['user_id'] = admin_id
            sess['mfa_verified'] = True
        res_adm = self.client.get('/dashboard')
        self.assertIn(b'Security Telemetry', res_adm.data)
        self.assertIn(b'User Directory', res_adm.data)
        self.assertIn(b'Audit Logs', res_adm.data)

    def test_rbac_protection(self):
        with self.app.app_context():
            user_id = User.query.filter_by(username='cyber_user').first().id
            auditor_id = User.query.filter_by(username='auditor').first().id
            admin_id = User.query.filter_by(username='admin').first().id

        # Standard USER denied access to /admin
        with self.client.session_transaction() as sess:
            sess['user_id'] = user_id
            sess['mfa_verified'] = True
        for path in ('/admin/', '/admin/users', '/admin/audit-logs'):
            res = self.client.get(path)
            self.assertEqual(res.status_code, 403)
            self.assertIn(b'Access Denied', res.data)

        # AUDITOR blocked from /admin/users
        with self.client.session_transaction() as sess:
            sess.clear()
            sess['user_id'] = auditor_id
            sess['mfa_verified'] = True
        self.assertEqual(self.client.get('/admin/users').status_code, 403)

        # ADMIN granted access to /admin/
        with self.client.session_transaction() as sess:
            sess.clear()
            sess['user_id'] = admin_id
            sess['mfa_verified'] = True
        res2 = self.client.get('/admin/')
        self.assertEqual(res2.status_code, 200)
        self.assertIn(b'Security Intelligence & Telemetry', res2.data)

    def test_admin_user_lock_toggle(self):
        with self.app.app_context():
            admin_id = User.query.filter_by(username='admin').first().id
            user_id = User.query.filter_by(username='cyber_user').first().id

        with self.client.session_transaction() as sess:
            sess['user_id'] = admin_id
            sess['mfa_verified'] = True

        res = self.client.post('/admin/users', data={
            'action': 'toggle_lock',
            'user_id': user_id
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'locked', res.data)

        with self.app.app_context():
            self.assertTrue(db.session.get(User, user_id).is_locked)

        res2 = self.client.post('/admin/users', data={
            'action': 'toggle_lock',
            'user_id': user_id
        }, follow_redirects=True)
        self.assertEqual(res2.status_code, 200)
        self.assertIn(b'unlocked', res2.data)

        with self.app.app_context():
            self.assertFalse(db.session.get(User, user_id).is_locked)

    def test_admin_change_user_role(self):
        with self.app.app_context():
            admin_id = User.query.filter_by(username='admin').first().id
            user_id = User.query.filter_by(username='cyber_user').first().id

        with self.client.session_transaction() as sess:
            sess['user_id'] = admin_id
            sess['mfa_verified'] = True

        res = self.client.post('/admin/users', data={
            'action': 'change_role',
            'user_id': user_id,
            'role_name': 'AUDITOR'
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)

        with self.app.app_context():
            self.assertEqual(db.session.get(User, user_id).role.name, 'AUDITOR')

    def test_audit_logs_view_and_export(self):
        with self.app.app_context():
            admin_id = User.query.filter_by(username='admin').first().id

        with self.client.session_transaction() as sess:
            sess['user_id'] = admin_id
            sess['mfa_verified'] = True

        res = self.client.get('/admin/audit-logs')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Immutable Security Audit Trail', res.data)

        res_csv = self.client.get('/admin/audit-logs/export')
        self.assertEqual(res_csv.status_code, 200)
        self.assertEqual(res_csv.mimetype, 'text/csv')
        self.assertIn(b'Timestamp (UTC)', res_csv.data)


if __name__ == '__main__':
    unittest.main()
