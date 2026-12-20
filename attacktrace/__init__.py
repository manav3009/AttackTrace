"""AttackTrace Flask Application Factory."""

from __future__ import annotations

import os
from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv(*args, **kwargs):
        return False

from attacktrace.config import Config
from attacktrace.extensions import csrf, db, limiter, socketio


def create_app(config_class: type = Config) -> Flask:
    load_dotenv()

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    app = Flask(
        __name__,
        template_folder=os.path.join(base_dir, "templates"),
        static_folder=os.path.join(base_dir, "static"),
    )
    app.config.from_object(config_class)

    # Support reverse proxies (Render, Nginx) for HTTPS scheme & client IP detection
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    socketio.init_app(
        app,
        cors_allowed_origins=app.config["SOCKETIO_CORS_ALLOWED_ORIGINS"],
        async_mode="threading",
    )

    from attacktrace.api import api_bp
    from attacktrace.views import views_bp

    app.register_blueprint(api_bp)
    app.register_blueprint(views_bp)

    with app.app_context():
        from attacktrace import models  # noqa: F401
        from attacktrace.detection import seed_default_rules

        db.create_all()
        seed_default_rules()

    return app
