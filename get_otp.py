import sys
import pyotp
from app import create_app
from app.models import User

def main():
    target = sys.argv[1] if len(sys.argv) > 1 else 'admin'
    app = create_app()
    with app.app_context():
        user = User.query.filter(
            (User.username == target) | (User.email == target)
        ).first()

        if not user:
            # Fallback to first user with mfa_secret if specified user not found
            user = User.query.filter(User.mfa_secret.isnot(None)).first()

        if not user:
            print(f"[-] No user with 2FA setup found in database.")
            return

        if not user.mfa_secret:
            print(f"[-] User '{user.username}' does not have 2FA enabled.")
            return

        totp = pyotp.TOTP(user.mfa_secret)
        current_otp = totp.now()
        print(f"\n[SecureAuthX 2FA Code]")
        print(f"   User: {user.username} ({user.email})")
        print(f"   Secret Key (for Google Authenticator): {user.mfa_secret}")
        print(f"   6-Digit OTP Right Now: {current_otp}\n")

if __name__ == '__main__':
    main()
