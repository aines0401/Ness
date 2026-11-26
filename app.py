import logging

from flask import Flask, jsonify, redirect, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

from gitops_manager import redact_secrets
from routes.namespaces import namespaces_bp


class _SecretRedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact_secrets(record.getMessage())
        record.args = None
        return True


def _configure_logging(flask_app: Flask) -> None:
    redactor = _SecretRedactingFilter()
    for name in (None, "werkzeug", "gitops_manager", flask_app.logger.name):
        target_logger = logging.getLogger(name)
        target_logger.addFilter(redactor)
        for handler in target_logger.handlers:
            handler.addFilter(redactor)


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
_configure_logging(app)
app.register_blueprint(namespaces_bp)


@app.route("/")
def index():
    return redirect(url_for("namespaces.namespaces_page"))


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok"}), 200


@app.errorhandler(Exception)
def handle_unexpected_error(exc: Exception):
    safe_msg = redact_secrets(str(exc))
    app.logger.error("Unhandled error: %s", safe_msg)
    return jsonify({"error": f"Unexpected server error: {safe_msg}"}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
