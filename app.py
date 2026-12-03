import logging
import os
import re
import sys
import time
import uuid
from urllib.parse import urlencode

from flask import Flask, g, jsonify, redirect, request, session, url_for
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
    "auth": ("\033[35m", " AUTH "),
    "gitops_manager": ("\033[34m", "GITOPS"),
    "gitops_manager.ado": ("\033[34m", " ADO  "),
}
PUBLIC_PATHS = ("/healthz", "/login", "/callback", "/logout")
_TRUTHY_VALUES = {"1", "true", "yes", "on"}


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


def _init_sso(flask_app: Flask):
    if os.getenv("SSO_ENABLED", "false").strip().lower() not in _TRUTHY_VALUES:
        return None

    required = ("FLASK_SECRET_KEY", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_METADATA_URL")
    missing = [key for key in required if not os.getenv(key, "").strip()]
    if missing:
        raise RuntimeError(f"SSO_ENABLED=true but missing required env vars: {', '.join(missing)}")

    from authlib.integrations.flask_client import OAuth

    flask_app.secret_key = os.getenv("FLASK_SECRET_KEY", "").strip()
    secure_cookie = os.getenv("SESSION_COOKIE_SECURE", "true").strip().lower() in _TRUTHY_VALUES
    flask_app.config.update(
        SESSION_COOKIE_SECURE=secure_cookie,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )

    oauth = OAuth(flask_app)
    oauth.register(
        name="rhbk",
        client_id=os.getenv("OIDC_CLIENT_ID", "").strip(),
        client_secret=os.getenv("OIDC_CLIENT_SECRET", "").strip(),
        server_metadata_url=os.getenv("OIDC_METADATA_URL", "").strip(),
        client_kwargs={"scope": os.getenv("OIDC_SCOPES", "openid profile email").strip()},
    )
    return oauth


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
_configure_logging(app)
oauth = _init_sso(app)
SSO_ENABLED = oauth is not None
app.register_blueprint(namespaces_bp)

logger = logging.getLogger("http")
auth_logger = logging.getLogger("auth")
logger.info(
    "Ness portal started | sso=%s | repo=%s | branch=%s | clusters=%s | ado=%s/%s/%s | pat=%s",
    "enabled" if SSO_ENABLED else "disabled",
    _clean_repo_url(os.getenv("GIT_REPO_URL", "").strip()) or "<unset>",
    os.getenv("GIT_BASE_BRANCH", "main").strip(),
    os.getenv("CLUSTERS", "dev,stage,prod").strip(),
    os.getenv("ADO_BASE_URL", "").strip() or "<unset>",
    os.getenv("ADO_PROJECT", "").strip() or "<unset>",
    os.getenv("ADO_REPO_NAME", "").strip() or "<unset>",
    "file" if os.getenv("ADO_PAT_FILE", "").strip() else ("env" if os.getenv("ADO_PAT", "").strip() else "missing"),
)


@app.before_request
def _start_request():
    g.start_time = time.perf_counter()
    g.req_token = REQUEST_ID.set(f"req-{uuid.uuid4().hex[:4]}")

    if SSO_ENABLED and not request.path.startswith(PUBLIC_PATHS) and not request.path.startswith("/static/"):
        if "user" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Session expired — please refresh and sign in again."}), 401
            return redirect(url_for("login"))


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


@app.route("/login")
def login():
    if not SSO_ENABLED:
        return redirect(url_for("index"))
    return oauth.rhbk.authorize_redirect(url_for("callback", _external=True))


def _extract_groups(userinfo: dict) -> list[str]:
    claim = os.getenv("OIDC_GROUPS_CLAIM", "groups").strip() or "groups"
    raw = userinfo.get(claim) or []
    if isinstance(raw, str):
        raw = [raw]
    groups = [str(g).strip().lstrip("/") for g in raw if str(g).strip()]
    pattern = os.getenv("SSO_GROUP_FILTER", "").strip()
    if pattern:
        regex = re.compile(pattern)
        groups = [g for g in groups if regex.search(g)]
    if len(groups) > 40:
        auth_logger.warning("User has %d SSO groups; consider setting SSO_GROUP_FILTER to avoid cookie size limits", len(groups))
    return sorted(set(groups))


@app.route("/callback")
def callback():
    if not SSO_ENABLED:
        return redirect(url_for("index"))
    token = oauth.rhbk.authorize_access_token()
    userinfo = token.get("userinfo") or oauth.rhbk.userinfo()
    username = userinfo.get("preferred_username") or userinfo.get("sub") or ""
    groups = _extract_groups(userinfo)
    session["user"] = {
        "username": username,
        "email": userinfo.get("email", ""),
        "name": userinfo.get("name", ""),
        "groups": groups,
    }
    if token.get("id_token"):
        session["id_token"] = token["id_token"]
    auth_logger.info('SSO login succeeded | user: "%s" | groups: %d', username, len(groups))
    return redirect(url_for("namespaces.namespaces_page"))


@app.route("/logout")
def logout():
    user = session.get("user", {}).get("username")
    id_token = session.get("id_token")
    session.clear()
    if user:
        auth_logger.info('SSO logout | user: "%s"', user)
    if not SSO_ENABLED:
        return redirect(url_for("index"))
    end_session = oauth.rhbk.load_server_metadata().get("end_session_endpoint")
    if end_session:
        params = {"post_logout_redirect_uri": url_for("index", _external=True)}
        if id_token:
            params["id_token_hint"] = id_token
        return redirect(f"{end_session}?{urlencode(params)}")
    return redirect(url_for("index"))


@app.errorhandler(Exception)
def handle_unexpected_error(exc: Exception):
    safe_msg = redact_secrets(str(exc))
    logger.exception("Unhandled error: %s", safe_msg)
    return jsonify({"error": f"Unexpected server error: {safe_msg}"}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
