from flask import Flask, render_template, g, session, redirect, url_for
from datetime import datetime, timezone
from app.config import Config
from app.models import db, User, Role

def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    
    # Initialize extensions
    db.init_app(app)
    
    # Context Processors for Templates
    @app.context_processor
    def inject_globals():
        user_id = session.get('user_id')
        current_user = db.session.get(User, user_id) if user_id else None
        return {
            'current_user': current_user,
            'app_name': app.config['APP_NAME'],
            'now': datetime.now(timezone.utc).replace(tzinfo=None)
        }
        
    # Register Blueprints
    from app.routes.auth import auth_bp
    from app.routes.mfa import mfa_bp
    from app.routes.dashboard import dashboard_bp
    from app.routes.admin import admin_bp
    from app.routes.api import api_bp
    
    app.register_blueprint(auth_bp)
    app.register_blueprint(mfa_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(api_bp)
    
    # Error Handlers
    @app.errorhandler(404)
    def not_found_error(error):
        return render_template('errors/404.html'), 404
        
    @app.errorhandler(403)
    def forbidden_error(error):
        return render_template('errors/403.html'), 403

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return render_template('errors/500.html'), 500
        
    # Root Route Redirection
    @app.route('/')
    def root():
        user_id = session.get('user_id')
        if user_id:
            return redirect(url_for('dashboard.index'))
        return redirect(url_for('auth.login'))

    return app
