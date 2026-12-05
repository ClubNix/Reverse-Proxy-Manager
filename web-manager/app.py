from datetime import timedelta

from flask import Flask, render_template
from flask_login import login_required
from werkzeug.middleware.proxy_fix import ProxyFix

from blueprints import manager
from blueprints.manager import ReverseProxyManager, logger
from blueprints.auth import bp as auth_bp, login_manager
import oidc
from db import init_db, get_or_create_secret_key

app = Flask(__name__)
app.secret_key = get_or_create_secret_key()
app.config['REMEMBER_COOKIE_DURATION'] = timedelta(days=30)
# The manager is served over HTTPS by the bundled nginx (port 8443), which
# is the only client that can reach it, so trust its forwarded headers and
# keep the session cookies off plain HTTP.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config['SESSION_COOKIE_SECURE'] = True
app.config['REMEMBER_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['REMEMBER_COOKIE_SAMESITE'] = 'Lax'

login_manager.init_app(app)
oidc.init_app(app)

app.register_blueprint(manager.bp)
app.register_blueprint(auth_bp)

with app.app_context():
    init_db()


@app.errorhandler(403)
def forbidden(e):
    return render_template('403.html'), 403


@app.route('/')
@login_required
def index():
    try:
        stats = ReverseProxyManager().get_stats()
    except OSError as e:
        # conf.d not mounted or unreadable: still show the home page
        logger.error(f'Could not compute home page statistics: {e}')
        stats = None
    return render_template('index.html', stats=stats)


if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=5000)
