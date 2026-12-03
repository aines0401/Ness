import logging
import os
import re
from pathlib import Path

import yaml
from flask import Blueprint, jsonify, render_template, request, session

from gitops_manager import GitOpsError, ValidationError, create_gitops_pr, redact_secrets

logger = logging.getLogger(__name__)
namespaces_bp = Blueprint("namespaces", __name__)

DNS_1123_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._@\\ -]{1,64}$")
VALID_SIZES = ("xs", "s", "m", "l", "xl")
VALID_SUBJECT_KINDS = ("Group", "User")
VALID_ROLES = ("infra-view", "admin")
CUSTOM_QUOTA_FIELDS = ("requests.cpu", "requests.memory", "limits.cpu", "limits.memory")
DEFAULT_CLUSTERS = ("dev", "stage", "prod")
DEFAULT_VALUES_PATH_TEMPLATE = "namespaces/{cluster}/values.yaml"


def _get_valid_clusters() -> tuple[str, ...]:
    raw = os.getenv("CLUSTERS", "").strip()
    clusters = tuple(c.strip() for c in raw.split(",") if c.strip()) if raw else DEFAULT_CLUSTERS
    return clusters or DEFAULT_CLUSTERS


def _resolve_values_path(cluster: str) -> str:
    template = os.getenv("TARGET_VALUES_PATH_TEMPLATE", DEFAULT_VALUES_PATH_TEMPLATE).strip() or DEFAULT_VALUES_PATH_TEMPLATE
    return template.format(cluster=cluster)


def _default_rb_name(ns_name: str, subject_name: str, role: str) -> str:
    ns_base = re.sub(r"^ns-", "", ns_name) or ns_name
    cleaned = re.sub(r"(?:\s*-\s*)?\b(?:non[\s-]+interactive|ni)\b|\bteam\b", " ", subject_name, flags=re.IGNORECASE)
    subj_slug = re.sub(r"[^a-z0-9]+", "-", cleaned.lower()).strip("-")
    parts = [ns_base, subj_slug, role] if subj_slug else [ns_base, role]
    return "-".join(parts)[:63].rstrip("-")


def validate_payload(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ValidationError("Invalid JSON payload.")

    username = str(data.get("username", "")).strip()
    if not username or not USERNAME_RE.match(username):
        raise ValidationError("Username is required (1-64 safe characters).")

    valid_clusters = _get_valid_clusters()
    cluster = str(data.get("cluster", "")).strip()
    if cluster not in valid_clusters:
        raise ValidationError(f"Cluster must be one of: {', '.join(valid_clusters)}.")

    name = str(data.get("name", "")).strip()
    if not name or len(name) > 63 or not DNS_1123_RE.match(name):
        raise ValidationError(
            "Namespace name must be a valid DNS-1123 lowercase label (a-z, 0-9, '-', max 63 chars)."
        )

    rq = data.get("resourceQuota") or {}
    rq_clean: dict = {"enabled": bool(rq.get("enabled", True))}
    if rq_clean["enabled"]:
        mode = rq.get("mode", "preset")
        if mode == "preset":
            size = str(rq.get("defaultValues", "")).strip()
            if size not in VALID_SIZES:
                raise ValidationError(f"Preset size must be one of: {', '.join(VALID_SIZES)}.")
            rq_clean.update(mode="preset", defaultValues=size)
        elif mode == "custom":
            custom = rq.get("customValues") or {}
            try:
                pods = int(custom.get("pods", 0))
            except (TypeError, ValueError) as exc:
                raise ValidationError("Custom quota 'pods' must be a positive integer.") from exc
            if pods <= 0:
                raise ValidationError("Custom quota 'pods' must be greater than 0.")
            values = {field: str(custom.get(field, "")).strip() for field in CUSTOM_QUOTA_FIELDS}
            if not all(values.values()):
                raise ValidationError("All custom quota fields are required.")
            rq_clean.update(mode="custom", customValues={"pods": pods, **values})
        else:
            raise ValidationError("Resource quota mode must be 'preset' or 'custom'.")

    raw_bindings = data.get("roleBindings")
    if not isinstance(raw_bindings, list) or not raw_bindings:
        raise ValidationError("At least one RoleBinding is required.")

    bindings = []
    for idx, rb in enumerate(raw_bindings, start=1):
        kind = str(rb.get("subjectKind", "Group")).strip()
        subject_name = str(rb.get("subjectName", "")).strip()
        role = str(rb.get("role", "")).strip()
        rb_name = str(rb.get("name", "")).strip() or _default_rb_name(name, subject_name, role)

        if kind not in VALID_SUBJECT_KINDS:
            raise ValidationError(f"RoleBinding #{idx}: Subject kind must be Group or User.")
        if not subject_name:
            raise ValidationError(f"RoleBinding #{idx}: Subject name is required.")
        if role not in VALID_ROLES:
            raise ValidationError(f"RoleBinding #{idx}: Role must be infra-view or admin.")
        if len(rb_name) > 63 or not DNS_1123_RE.match(rb_name):
            raise ValidationError(f"RoleBinding #{idx}: Name '{rb_name}' must be DNS-1123 lowercase.")

        bindings.append({"name": rb_name, "subjectKind": kind, "subjectName": subject_name, "role": role})

    return {
        "username": username,
        "cluster": cluster,
        "name": name,
        "deleteProtection": bool(data.get("deleteProtection", True)),
        "resourceQuota": rq_clean,
        "roleBindings": bindings,
    }


def build_project_entry(spec: dict) -> dict:
    entry: dict = {"name": spec["name"]}
    if spec["deleteProtection"]:
        entry["annotations"] = {"argocd.argoproj.io/sync-options": "Delete=false"}

    rq = spec["resourceQuota"]
    if rq["enabled"]:
        hard = (
            {"defaultValues": rq["defaultValues"]}
            if rq["mode"] == "preset"
            else {"customValues": rq["customValues"]}
        )
        entry["resourceQuota"] = {"enabled": True, "hard": hard}
    else:
        entry["resourceQuota"] = {"enabled": False}

    entry["roleBindings"] = {
        "instances": [
            {
                "name": rb["name"],
                "subjects": [{"kind": rb["subjectKind"], "name": rb["subjectName"]}],
                "roleRef": {"kind": "ClusterRole", "name": rb["role"]},
            }
            for rb in spec["roleBindings"]
        ]
    }
    return entry


def append_project_entry(file_path: str | Path, spec: dict) -> None:
    path = Path(file_path)
    raw = path.read_text(encoding="utf-8") if path.exists() else ""
    data = yaml.safe_load(raw) if raw.strip() else {}
    if not isinstance(data, dict):
        raise ValidationError("Target values file must contain a YAML mapping.")

    projects = data.get("projects")
    if not isinstance(projects, list):
        projects = []
        data["projects"] = projects

    if any(isinstance(item, dict) and item.get("name") == spec["name"] for item in projects):
        raise ValidationError(f"Namespace '{spec['name']}' already exists in values file.")

    projects.append(build_project_entry(spec))
    dumped = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False)
    path.write_text(dumped, encoding="utf-8", newline="\n")


@namespaces_bp.route("/namespaces", methods=["GET"])
def namespaces_page():
    return render_template("namespaces.html", active_page="namespaces", clusters=_get_valid_clusters())


@namespaces_bp.route("/api/namespaces", methods=["POST"])
def create_namespace_pr():
    ns_name = "<unknown>"
    try:
        raw_payload = request.get_json(silent=True)
        payload = dict(raw_payload) if isinstance(raw_payload, dict) else raw_payload
        if isinstance(payload, dict) and isinstance(session.get("user"), dict):
            payload["username"] = session["user"].get("username", "")
        spec = validate_payload(payload)
        ns_name = spec["name"]
        cluster = spec["cluster"]
        target_path = _resolve_values_path(cluster)
        rq = spec["resourceQuota"]
        quota_desc = (
            "off"
            if not rq["enabled"]
            else (rq["defaultValues"].upper() if rq["mode"] == "preset" else f"custom({rq['customValues']['pods']} pods)")
        )
        username = spec["username"]
        logger.info(
            'POST /api/namespaces | user: "%s" | cluster: "%s" | ns: "%s" | quota: "%s" | roles: %d',
            username,
            cluster,
            ns_name,
            quota_desc,
            len(spec["roleBindings"]),
        )
        pr = create_gitops_pr(
            branch_prefix=f"provision/{cluster}-{ns_name}",
            commit_message=f"feat({cluster}): add namespace {ns_name}",
            pr_title=f"Provision namespace {ns_name} ({cluster})",
            pr_description=f"Self-service request to provision OpenShift namespace `{ns_name}` on cluster `{cluster}`.",
            modifier_fn=lambda path: append_project_entry(path, spec),
            target_path=target_path,
            username=username,
        )
        return jsonify({"success": True, "data": {**pr, "namespace": ns_name, "cluster": cluster, "targetPath": target_path}}), 201
    except ValidationError as exc:
        logger.warning('POST /api/namespaces validation failed (ns: "%s"): %s', ns_name, exc)
        return jsonify({"error": str(exc)}), 400
    except GitOpsError as exc:
        logger.error('POST /api/namespaces GitOps failed (ns: "%s"): %s', ns_name, exc)
        return jsonify({"error": str(exc)}), 502
    except Exception as exc:
        safe_msg = redact_secrets(str(exc))
        logger.exception('POST /api/namespaces unexpected error (ns: "%s"): %s', ns_name, safe_msg)
        return jsonify({"error": f"Unexpected server error: {safe_msg}"}), 500
