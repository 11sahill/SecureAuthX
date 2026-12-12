import ipaddress
from flask import Flask, render_template, session, redirect, url_for
from datetime import datetime, timezone
from werkzeug.middleware.proxy_fix import ProxyFix
from app.config import Config
from app.models import db, User, LoginOTP


class TrustedProxyMiddleware:
    """Applies ProxyFix only when REMOTE_ADDR belongs to a configured trusted proxy CIDR."""

    def __init__(self, wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1, trusted_cidrs=()):
        self.raw_app = wsgi_app
        self.proxy_app = ProxyFix(
            wsgi_app,
            x_for=x_for,
            x_proto=x_proto,
            x_host=x_host,
            x_port=x_port,
            x_prefix=x_prefix,
        )
        self.trusted_networks = []
        for cidr in trusted_cidrs:
            try:
                self.trusted_networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                continue

    def _is_trusted_proxy(self, remote_addr):
        if not remote_addr or not self.trusted_networks:
            return False
        try:
            addr = ipaddress.ip_address(remote_addr.strip())
        except ValueError:
            return False
        return any(addr in net for net in self.trusted_networks)

    def __call__(self, environ, start_response):
        if self._is_trusted_proxy(environ.get('REMOTE_ADDR')):
            return self.proxy_app(environ, start_response)
        return self.raw_app(environ, start_response)


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    proxy_hops = int(app.config.get('TRUSTED_PROXY_COUNT', 1) or 0)
    if proxy_hops > 0:
        app.wsgi_app = TrustedProxyMiddleware(
            app.wsgi_app,
            x_for=proxy_hops,
            x_proto=proxy_hops,
            x_host=proxy_hops,
            x_port=proxy_hops,
            x_prefix=proxy_hops,
            trusted_cidrs=app.config.get('TRUSTED_PROXY_CIDRS', ()),
        )

    # Initialize extensions
    db.init_app(app)
    app._tables_verified = False

    @app.before_request
    def _ensure_tables_ready():
        if not app._tables_verified:
            try:
                db.create_all()
                if not app.config.get('TESTING') and User.query.count() == 0:
                    from seed import seed_database
                    seed_database()
            except Exception:
                pass
            app._tables_verified = True

    from app.utils.security import parse_device_info

    @app.template_filter('device_details')
    def device_details_filter(user_agent_str):
        return parse_device_info(user_agent_str)

    # Context Processors for Templates
    @app.context_processor
    def inject_globals():
        current_user = None
        user_id = session.get('user_id')
        if user_id:
            candidate = db.session.get(User, user_id)
            if candidate and (not candidate.mfa_enabled or session.get('mfa_verified', False)):
                current_user = candidate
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
        from app.utils.decorators import get_current_user
        user = get_current_user()
        if user:
            if user.mfa_enabled and not session.get('mfa_verified', False):
                return redirect(url_for('auth.mfa_verify'))
            return redirect(url_for('dashboard.index'))
        return redirect(url_for('auth.login'))

    return app
