import logging
import os
import sys
import time
import uuid

from flask import Flask, g, jsonify, redirect, request, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

from gitops_manager import REQUEST_ID, _clean_repo_url, redact_secrets
from routes.namespaces import namespaces_bp

RESET, DIM = "\033[0m", "\033[90m"
LEVEL_STYLE = {
    "DEBUG": (DIM, "DEBUG"),
    "INFO": ("\033[36m", "INFO "),
    "WARNING": ("\033[33m", "WARN "),
    "ERROR": ("\033[1;31m", "ERROR"),
    "CRITICAL": ("\033[1;31m", "ERROR"),
}
MODULE_STYLE = {
    "routes.namespaces": ("\033[35m", " HTTP "),
    "http": ("\033[35m", " HTTP "),
    "gitops_manager": ("\033[34m", "GITOPS"),
    "gitops_manager.ado": ("\033[34m", " ADO  "),
}


class AnsiColorFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        ts = self.formatTime(record, "%Y-%m-%d %H:%M:%S")
        lvl_c, lvl_t = LEVEL_STYLE.get(record.levelname, ("\033[36m", record.levelname[:5].center(5)))
        mod_c, mod_t = MODULE_STYLE.get(record.name, ("\033[35m", record.name.split(".")[-1][:6].upper().center(6)))
        req_id = REQUEST_ID.get()
        req_part = f" {DIM}[ {req_id} ]{RESET}" if req_id else ""
        msg = redact_secrets(record.getMessage())
        dur = getattr(record, "duration", None)
        dur_part = f" {DIM}[ took {dur:.2f}s ]{RESET}" if dur is not None else ""
        line = f"{DIM}[ {ts} ]{RESET} {lvl_c}[ {lvl_t} ]{RESET} {mod_c}[ {mod_t} ]{RESET}{req_part} {msg}{dur_part}{RESET}"
        if record.exc_info:
            line += "\n" + redact_secrets(self.formatException(record.exc_info)) + RESET
        return line


def _configure_logging(flask_app: Flask) -> None:
    level = getattr(logging, os.getenv("LOG_LEVEL", "INFO").strip().upper(), logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(level)
    handler.setFormatter(AnsiColorFormatter())

    root = logging.getLogger()
    root.setLevel(level)
    root.handlers = [handler]

    flask_app.logger.handlers.clear()
    flask_app.logger.propagate = True
    logging.getLogger("werkzeug").setLevel(logging.WARNING)


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
_configure_logging(app)
app.register_blueprint(namespaces_bp)

logger = logging.getLogger("http")
logger.info(
    "Ness portal started | repo=%s | branch=%s | target=%s | ado=%s/%s/%s | pat=%s",
    _clean_repo_url(os.getenv("GIT_REPO_URL", "").strip()) or "<unset>",
    os.getenv("GIT_BASE_BRANCH", "main").strip(),
    os.getenv("TARGET_VALUES_PATH", "values.yaml").strip(),
    os.getenv("ADO_BASE_URL", "").strip() or "<unset>",
    os.getenv("ADO_PROJECT", "").strip() or "<unset>",
    os.getenv("ADO_REPO_NAME", "").strip() or "<unset>",
    "file" if os.getenv("ADO_PAT_FILE", "").strip() else ("env" if os.getenv("ADO_PAT", "").strip() else "missing"),
)


@app.before_request
def _start_request():
    g.start_time = time.perf_counter()
    g.req_token = REQUEST_ID.set(f"req-{uuid.uuid4().hex[:4]}")


@app.after_request
def _log_response(response):
    elapsed = time.perf_counter() - getattr(g, "start_time", time.perf_counter())
    if request.path == "/healthz":
        logger.debug("GET /healthz -> %s", response.status, extra={"duration": elapsed})
        return response
    if request.path.startswith("/static/") and response.status_code < 400:
        logger.debug("%s %s -> %s", request.method, request.path, response.status, extra={"duration": elapsed})
        return response
    code = response.status_code
    color = "\033[32m" if code < 300 else ("\033[33m" if code < 500 else "\033[31m")
    level = logging.INFO if code < 400 else (logging.WARNING if code < 500 else logging.ERROR)
    logger.log(level, "Request completed -> %s%s%s", color, response.status, RESET, extra={"duration": elapsed})
    return response


@app.teardown_request
def _end_request(_exc):
    token = getattr(g, "req_token", None)
    if token is not None:
        REQUEST_ID.reset(token)


@app.route("/")
def index():
    return redirect(url_for("namespaces.namespaces_page"))


@app.route("/healthz")
def healthz():
    return "OK", 200


@app.errorhandler(Exception)
def handle_unexpected_error(exc: Exception):
    safe_msg = redact_secrets(str(exc))
    logger.exception("Unhandled error: %s", safe_msg)
    return jsonify({"error": f"Unexpected server error: {safe_msg}"}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
