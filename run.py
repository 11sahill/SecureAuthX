import os

from sqlalchemy import false
from app import create_app
from seed import seed_database
from app.models import db, User

app = create_app()

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        # Seed if empty
        if User.query.count() == 0:
            print("[+] Database empty. Running initial database seed...")
            seed_database()

    print("\n==================================================================")
    print("      SecureAuthX - Advanced Multi-Factor Authentication Platform   ")
    print("==================================================================")
    print("  Server URL: http://127.0.0.1:5000")
    print("  Default Admin: admin@secureauthx.io / Admin@123456")
    print("==================================================================\n")
    
    app.run(host='0.0.0.0', port=5000, debug=false)
