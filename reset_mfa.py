import sys
from app import create_app, db
from app.models import User
from app.utils.security import record_audit_log

def main():
    if len(sys.argv) < 2:
        print("Usage: python reset_mfa.py <username_or_email>")
        return

    target = sys.argv[1].strip()
    app = create_app()
    with app.app_context():
        user = User.query.filter(
            (User.username == target) | (User.email == target)
        ).first()

        if not user:
            print(f"[-] User '{target}' not found in database.")
            return

        if not user.mfa_enabled:
            print(f"[*] User '{user.username}' does not have 2FA enabled.")
            return

        user.mfa_enabled = False
        user.mfa_secret = None
        db.session.commit()

        print(f"[OK] Successfully reset and disabled 2FA for user '{user.username}' ({user.email}).")
        print("     The user can now log in using just their password, or set up 2FA again from their profile.")

if __name__ == '__main__':
    main()
