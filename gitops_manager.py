import base64
import contextvars
import logging
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

import requests

logger = logging.getLogger("gitops_manager")
ado_logger = logging.getLogger("gitops_manager.ado")
REQUEST_ID: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="")

_AUTH_HEADER_RE = re.compile(r"(?i)(Authorization:\s*(?:Basic|Bearer)\s+)\S+")
_URL_CREDS_RE = re.compile(r"(https?://)[^/\s@]+@")
_FALSY_VALUES = {"0", "false", "no", "off"}


class ValidationError(Exception):
    pass


class GitOpsError(Exception):
    pass


def load_ado_pat() -> str:
    pat_file = os.getenv("ADO_PAT_FILE", "").strip()
    if not pat_file:
        return os.getenv("ADO_PAT", "").strip()
    try:
        pat = Path(pat_file).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise GitOpsError(f"Failed to read ADO_PAT_FILE '{pat_file}': {exc.strerror or exc}") from exc
    if not pat:
        raise GitOpsError(f"ADO_PAT_FILE '{pat_file}' is empty.")
    return pat


def _clean_repo_url(repo_url: str) -> str:
    parts = urlsplit(repo_url)
    return urlunsplit((parts.scheme, parts.netloc.split("@")[-1], parts.path, parts.query, parts.fragment))


def _basic_auth_token(pat: str) -> str:
    return base64.b64encode(f":{pat}".encode("utf-8")).decode("ascii")


def _resolve_requests_verify() -> bool | str:
    if os.getenv("AZURE_DEVOPS_VERIFY_SSL", "true").strip().lower() in _FALSY_VALUES:
        return False
    return os.getenv("REQUESTS_CA_BUNDLE", "").strip() or os.getenv("CURL_CA_BUNDLE", "").strip() or True


def redact_secrets(text: str, pat: str = "") -> str:
    if not text:
        return text
    result = _URL_CREDS_RE.sub(r"\1***@", _AUTH_HEADER_RE.sub(r"\1***REDACTED***", str(text)))

    secret = pat
    if not secret:
        try:
            secret = load_ado_pat()
        except GitOpsError:
            secret = os.getenv("ADO_PAT", "").strip()

    secrets = set()
    if secret:
        secrets.update(
            {
                secret,
                quote(secret, safe=""),
                _basic_auth_token(secret),
                base64.b64encode(secret.encode("utf-8")).decode("ascii"),
            }
        )
    for env_key in ("OIDC_CLIENT_SECRET", "FLASK_SECRET_KEY"):
        val = os.getenv(env_key, "").strip()
        if val:
            secrets.add(val)

    for variant in secrets:
        if variant:
            result = result.replace(variant, "***REDACTED***")
    return result


def _run_git(
    args: list[str],
    *,
    env: dict[str, str],
    pat: str,
    cwd: Path | None = None,
    auth_header: str | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    cmd = ["git", *(["-c", f"http.extraHeader={auth_header}"] if auth_header else []), *args]
    try:
        return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=True, timeout=timeout)
    except FileNotFoundError:
        logger.error("Git executable not found in PATH")
        raise GitOpsError("Git executable is not installed or not in PATH.") from None
    except subprocess.TimeoutExpired:
        logger.error("Git command timed out after %ss: git %s", timeout, args[0] if args else "")
        raise GitOpsError(f"Git operation timed out after {timeout}s.") from None
    except subprocess.CalledProcessError as exc:
        detail = redact_secrets(f"{exc.stderr or ''} {exc.stdout or ''}".strip() or f"exit code {exc.returncode}", pat)
        logger.error("Git command failed (git %s, rc=%s): %s", args[0] if args else "", exc.returncode, detail)
        raise GitOpsError(f"Git operation failed: {detail}") from None


def create_gitops_pr(
    branch_prefix: str,
    commit_message: str,
    pr_title: str,
    pr_description: str,
    modifier_fn,
    target_path: str | None = None,
    username: str | None = None,
) -> dict:
    repo_url = os.getenv("GIT_REPO_URL", "").strip()
    base_branch = os.getenv("GIT_BASE_BRANCH", "main").strip()
    ado_base_url = os.getenv("ADO_BASE_URL", "").strip().rstrip("/")
    ado_project = os.getenv("ADO_PROJECT", "").strip()
    ado_repo_name = os.getenv("ADO_REPO_NAME", "").strip()
    ado_pat = load_ado_pat()
    ado_api_version = os.getenv("ADO_API_VERSION", "6.0").strip()
    values_path = (target_path or os.getenv("TARGET_VALUES_PATH", "values.yaml")).strip()

    missing = [
        key
        for key, val in (
            ("GIT_REPO_URL", repo_url),
            ("ADO_BASE_URL", ado_base_url),
            ("ADO_PROJECT", ado_project),
            ("ADO_REPO_NAME", ado_repo_name),
            ("ADO_PAT or ADO_PAT_FILE", ado_pat),
        )
        if not val
    ]
    if missing:
        raise GitOpsError(f"Missing required configuration: {', '.join(missing)}")

    clean_url = _clean_repo_url(repo_url)
    auth_header = f"Authorization: Basic {_basic_auth_token(ado_pat)}"
    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    branch_name = f"{branch_prefix}-{int(time.time())}"
    git_user_name = os.getenv("GIT_USER_NAME", "Ness GitOps Bot").strip() or "Ness GitOps Bot"
    git_user_email = os.getenv("GIT_USER_EMAIL", "ness-bot@internal.local").strip() or "ness-bot@internal.local"
    verify_ssl = _resolve_requests_verify()
    tmp_base = "/tmp" if Path("/tmp").is_dir() else None

    requester = (username or "").strip()
    final_pr_title = f"[Requested by: {requester}] {pr_title}" if requester else pr_title
    final_pr_description = f"Requested by: {requester}\n\n{pr_description}" if requester else pr_description
    commit_args = ["commit", "-m", commit_message]
    if requester:
        author_email = requester if "@" in requester else f"{requester}@corp.internal"
        commit_args = ["commit", f"--author={requester} <{author_email}>", "-m", commit_message]

    try:
        with tempfile.TemporaryDirectory(prefix="gitops-", dir=tmp_base) as tmpdir:
            repo_dir = Path(tmpdir)
            t0 = time.perf_counter()
            logger.info("Cloning repository (depth=1) from %s (branch: %s)...", clean_url, base_branch)
            _run_git(
                ["clone", "--branch", base_branch, "--depth", "1", "--", clean_url, str(repo_dir)],
                env=git_env,
                pat=ado_pat,
                auth_header=auth_header,
            )
            _run_git(["checkout", "-b", branch_name], cwd=repo_dir, env=git_env, pat=ado_pat)
            _run_git(["config", "user.name", git_user_name], cwd=repo_dir, env=git_env, pat=ado_pat)
            _run_git(["config", "user.email", git_user_email], cwd=repo_dir, env=git_env, pat=ado_pat)

            target_file = repo_dir / values_path
            if not target_file.resolve().is_relative_to(repo_dir.resolve()):
                raise ValidationError("Invalid target values path.")
            target_file.parent.mkdir(parents=True, exist_ok=True)
            logger.info('Modifying %s and committing to "%s"', values_path, branch_name)
            modifier_fn(target_file)

            _run_git(["add", "--", values_path], cwd=repo_dir, env=git_env, pat=ado_pat)
            _run_git(commit_args, cwd=repo_dir, env=git_env, pat=ado_pat)
            _run_git(
                ["push", "--set-upstream", "origin", branch_name],
                cwd=repo_dir,
                env=git_env,
                pat=ado_pat,
                auth_header=auth_header,
            )
            logger.info('Pushed branch "%s"', branch_name, extra={"duration": time.perf_counter() - t0})

        proj_q, repo_q = quote(ado_project, safe=""), quote(ado_repo_name, safe="")
        pr_api_url = f"{ado_base_url}/{proj_q}/_apis/git/repositories/{repo_q}/pullrequests?api-version={ado_api_version}"
        if verify_ssl is False:
            ado_logger.warning("AZURE_DEVOPS_VERIFY_SSL is disabled; skipping TLS verification")

        t_pr = time.perf_counter()
        resp = requests.post(
            pr_api_url,
            auth=("", ado_pat),
            json={
                "sourceRefName": f"refs/heads/{branch_name}",
                "targetRefName": f"refs/heads/{base_branch}",
                "title": final_pr_title,
                "description": final_pr_description,
            },
            verify=verify_ssl,
            timeout=30,
        )
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("message", resp.text)
            except ValueError:
                detail = resp.text
            safe_detail = redact_secrets(str(detail), ado_pat)
            ado_logger.error("PR creation failed (%s): %s", resp.status_code, safe_detail)
            raise GitOpsError(f"Azure DevOps PR creation failed ({resp.status_code}): {safe_detail}")

        pr_id = resp.json()["pullRequestId"]
        pr_url = f"{ado_base_url}/{proj_q}/_git/{repo_q}/pullrequest/{pr_id}"
        ado_logger.info("Created Pull Request #%s", pr_id, extra={"duration": time.perf_counter() - t_pr})
        return {"prId": pr_id, "prUrl": pr_url}
    except (ValidationError, GitOpsError):
        raise
    except requests.RequestException as exc:
        safe_msg = redact_secrets(str(exc), ado_pat)
        ado_logger.error("Azure DevOps API request failed: %s", safe_msg)
        raise GitOpsError(f"Azure DevOps API request failed: {safe_msg}") from None
    except Exception as exc:
        safe_msg = redact_secrets(str(exc), ado_pat)
        logger.exception("Unexpected GitOps error: %s", safe_msg)
        raise GitOpsError(f"Unexpected GitOps error: {safe_msg}") from None
