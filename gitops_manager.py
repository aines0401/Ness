import base64
import logging
import os
import re
import shutil
import tempfile
import uuid
from urllib.parse import quote, urlsplit, urlunsplit

import requests
from git import Git, GitCommandError, Repo

logger = logging.getLogger(__name__)

_AUTH_HEADER_RE = re.compile(r"(?i)(Authorization:\s*Basic\s+)\S+")
_URL_CREDS_RE = re.compile(r"(https?://)[^/\s@]+@")


class ValidationError(Exception):
    pass


class GitOpsError(Exception):
    pass


def load_ado_pat() -> str:
    pat_file = os.getenv("ADO_PAT_FILE", "").strip()
    if pat_file:
        try:
            with open(pat_file, "r", encoding="utf-8") as fh:
                pat = fh.read().strip()
        except OSError as exc:
            raise GitOpsError(f"Failed to read ADO_PAT_FILE '{pat_file}': {exc.strerror or exc}") from exc
        if not pat:
            raise GitOpsError(f"ADO_PAT_FILE '{pat_file}' is empty.")
        return pat
    return os.getenv("ADO_PAT", "").strip()


def _clean_repo_url(repo_url: str) -> str:
    parts = urlsplit(repo_url)
    host = parts.netloc.split("@")[-1]
    return urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))


def _basic_auth_token(pat: str) -> str:
    return base64.b64encode(f":{pat}".encode("utf-8")).decode("ascii")


def redact_secrets(text: str, pat: str = "") -> str:
    if not text:
        return text
    result = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", str(text))
    result = _URL_CREDS_RE.sub(r"\1[REDACTED]@", result)

    secret = pat
    if not secret:
        try:
            secret = load_ado_pat()
        except GitOpsError:
            secret = os.getenv("ADO_PAT", "").strip()

    if secret:
        variants = {
            secret,
            quote(secret, safe=""),
            _basic_auth_token(secret),
            base64.b64encode(secret.encode("utf-8")).decode("ascii"),
        }
        for variant in variants:
            if variant:
                result = result.replace(variant, "[REDACTED]")
    return result


def create_gitops_pr(
    branch_prefix: str,
    commit_message: str,
    pr_title: str,
    pr_description: str,
    modifier_fn,
    target_path: str | None = None,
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
        name
        for name, val in [
            ("GIT_REPO_URL", repo_url),
            ("ADO_BASE_URL", ado_base_url),
            ("ADO_PROJECT", ado_project),
            ("ADO_REPO_NAME", ado_repo_name),
            ("ADO_PAT or ADO_PAT_FILE", ado_pat),
        ]
        if not val
    ]
    if missing:
        raise GitOpsError(f"Missing required configuration: {', '.join(missing)}")

    clean_url = _clean_repo_url(repo_url)
    auth_header = f"Authorization: Basic {_basic_auth_token(ado_pat)}"
    git_env = {"GIT_TERMINAL_PROMPT": "0"}
    branch_name = f"{branch_prefix}-{uuid.uuid4().hex[:6]}"
    tmpdir = tempfile.mkdtemp(prefix="gitops-")

    try:
        try:
            Git().execute(
                [
                    "git",
                    "-c",
                    f"http.extraHeader={auth_header}",
                    "clone",
                    "--branch",
                    base_branch,
                    "--depth",
                    "1",
                    "--",
                    clean_url,
                    tmpdir,
                ],
                env=git_env,
            )
            repo = Repo(tmpdir)
            repo.git.checkout("-b", branch_name)
        except GitCommandError as exc:
            safe_msg = redact_secrets(f"{exc} {exc.stdout or ''} {exc.stderr or ''}", ado_pat)
            logger.error("Git clone/checkout failed: %s", safe_msg)
            raise GitOpsError(f"Git operation failed: {redact_secrets(str(exc), ado_pat)}") from None

        full_target = os.path.join(tmpdir, values_path)
        os.makedirs(os.path.dirname(full_target) or tmpdir, exist_ok=True)
        modifier_fn(full_target)

        try:
            with repo.config_writer() as cfg:
                cfg.set_value("user", "name", os.getenv("GIT_USER_NAME", "Ness"))
                cfg.set_value("user", "email", os.getenv("GIT_USER_EMAIL", "self-service@gitops.local"))

            repo.index.add([values_path])
            repo.index.commit(commit_message)
            repo.git.execute(
                [
                    "git",
                    "-c",
                    f"http.extraHeader={auth_header}",
                    "push",
                    "--set-upstream",
                    "origin",
                    branch_name,
                ],
                env=git_env,
            )
        except GitCommandError as exc:
            safe_msg = redact_secrets(f"{exc} {exc.stdout or ''} {exc.stderr or ''}", ado_pat)
            logger.error("Git commit/push failed: %s", safe_msg)
            raise GitOpsError(f"Git operation failed: {redact_secrets(str(exc), ado_pat)}") from None

        pr_api_url = (
            f"{ado_base_url}/{quote(ado_project, safe='')}"
            f"/_apis/git/repositories/{quote(ado_repo_name, safe='')}"
            f"/pullrequests?api-version={ado_api_version}"
        )
        try:
            resp = requests.post(
                pr_api_url,
                auth=("", ado_pat),
                json={
                    "sourceRefName": f"refs/heads/{branch_name}",
                    "targetRefName": f"refs/heads/{base_branch}",
                    "title": pr_title,
                    "description": pr_description,
                },
                timeout=30,
            )
        except requests.RequestException as exc:
            safe_msg = redact_secrets(str(exc), ado_pat)
            logger.error("Azure DevOps API request failed: %s", safe_msg)
            raise GitOpsError(f"Azure DevOps API request failed: {safe_msg}") from None

        if resp.status_code >= 400:
            try:
                detail = resp.json().get("message", resp.text)
            except ValueError:
                detail = resp.text
            safe_detail = redact_secrets(str(detail), ado_pat)
            logger.error("Azure DevOps PR creation failed (%s): %s", resp.status_code, safe_detail)
            raise GitOpsError(f"Azure DevOps PR creation failed ({resp.status_code}): {safe_detail}")

        pr_id = resp.json()["pullRequestId"]
        pr_url = (
            f"{ado_base_url}/{quote(ado_project, safe='')}"
            f"/_git/{quote(ado_repo_name, safe='')}/pullrequest/{pr_id}"
        )
        return {"prId": pr_id, "prUrl": pr_url}
    except (ValidationError, GitOpsError):
        raise
    except Exception as exc:
        safe_msg = redact_secrets(str(exc), ado_pat)
        logger.error("Unexpected GitOps error: %s", safe_msg)
        raise GitOpsError(f"Unexpected GitOps error: {safe_msg}") from None
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
