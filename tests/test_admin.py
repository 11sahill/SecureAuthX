import unittest
from app import create_app
from app.models import db, User, Role, AuditLog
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

    def test_rbac_protection(self):
        # Standard USER denied access to /admin
        with self.app.app_context():
            user = User.query.filter_by(username='cyber_user').first()
            user_id = user.id

        with self.client.session_transaction() as sess:
            sess['user_id'] = user_id
            sess['mfa_verified'] = True

        res = self.client.get('/admin/', follow_redirects=True)
        self.assertIn(b'Access Denied', res.data)

        # ADMIN granted access to /admin
        with self.app.app_context():
            admin = User.query.filter_by(username='admin').first()
            admin_id = admin.id

        with self.client.session_transaction() as sess:
            sess['user_id'] = admin_id
            sess['mfa_verified'] = True

        res2 = self.client.get('/admin/')
        self.assertEqual(res2.status_code, 200)
        self.assertIn(b'Security Intelligence & Telemetry', res2.data)

    def test_admin_user_lock_toggle(self):
        with self.app.app_context():
            admin = User.query.filter_by(username='admin').first()
            user = User.query.filter_by(username='cyber_user').first()
            admin_id = admin.id
            user_id = user.id

        with self.client.session_transaction() as sess:
            sess['user_id'] = admin_id
            sess['mfa_verified'] = True

        # Lock account
        res = self.client.post('/admin/users', data={
            'action': 'toggle_lock',
            'user_id': user_id
        }, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'locked', res.data)

        with self.app.app_context():
            u = db.session.get(User, user_id)
            self.assertTrue(u.is_locked)

        # Unlock account
        res2 = self.client.post('/admin/users', data={
            'action': 'toggle_lock',
            'user_id': user_id
        }, follow_redirects=True)
        self.assertEqual(res2.status_code, 200)
        self.assertIn(b'unlocked', res2.data)

        with self.app.app_context():
            u2 = db.session.get(User, user_id)
            self.assertFalse(u2.is_locked)

    def test_admin_change_user_role(self):
        with self.app.app_context():
            admin = User.query.filter_by(username='admin').first()
            user = User.query.filter_by(username='cyber_user').first()
            admin_id = admin.id
            user_id = user.id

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
            u = db.session.get(User, user_id)
            self.assertEqual(u.role.name, 'AUDITOR')

    def test_audit_logs_view_and_export(self):
        with self.app.app_context():
            admin = User.query.filter_by(username='admin').first()
            admin_id = admin.id

        with self.client.session_transaction() as sess:
            sess['user_id'] = admin_id
            sess['mfa_verified'] = True

        res = self.client.get('/admin/audit-logs')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'Immutable Security Audit Trail', res.data)

        # Export CSV
        res_csv = self.client.get('/admin/audit-logs/export')
        self.assertEqual(res_csv.status_code, 200)
        self.assertEqual(res_csv.mimetype, 'text/csv')
        self.assertIn(b'Timestamp (UTC)', res_csv.data)

if __name__ == '__main__':
    unittest.main()
