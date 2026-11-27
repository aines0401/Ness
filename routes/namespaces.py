import os
import re

import yaml
from flask import Blueprint, jsonify, render_template, request

from gitops_manager import GitOpsError, ValidationError, create_gitops_pr, redact_secrets

namespaces_bp = Blueprint("namespaces", __name__)

DNS_1123_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
VALID_SIZES = ("xs", "s", "m", "l", "xl")
VALID_SUBJECT_KINDS = ("Group", "User")
VALID_ROLES = ("infra-view", "admin")


def _yaml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _slugify(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def _clean_subject_for_rb(subject_name: str) -> str:
    cleaned = re.sub(r"(?:\s*-\s*)?\bnon[\s-]+interactive\b", " ", subject_name, flags=re.IGNORECASE)
    cleaned = re.sub(r"(?:\s*-\s*)?\bni\b", " ", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\bteam\b", " ", cleaned, flags=re.IGNORECASE)
    return _slugify(cleaned)


def _default_rb_name(ns_name: str, subject_name: str, role: str) -> str:
    ns_base = re.sub(r"^ns-", "", ns_name) or ns_name
    subj_slug = _clean_subject_for_rb(subject_name)
    parts = [ns_base, subj_slug, role] if subj_slug else [ns_base, role]
    return "-".join(parts)[:63].rstrip("-")


def validate_payload(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ValidationError("Invalid JSON payload.")

    name = str(data.get("name", "")).strip()
    if not name or len(name) > 63 or not DNS_1123_RE.match(name):
        raise ValidationError(
            "Namespace name must be a valid DNS-1123 lowercase label (a-z, 0-9, '-', max 63 chars)."
        )

    delete_protection = bool(data.get("deleteProtection", True))

    rq = data.get("resourceQuota") or {}
    rq_enabled = bool(rq.get("enabled", True))
    rq_clean = {"enabled": rq_enabled}

    if rq_enabled:
        mode = rq.get("mode", "preset")
        if mode == "preset":
            size = str(rq.get("defaultValues", "")).strip()
            if size not in VALID_SIZES:
                raise ValidationError(f"Preset size must be one of: {', '.join(VALID_SIZES)}.")
            rq_clean["mode"] = "preset"
            rq_clean["defaultValues"] = size
        elif mode == "custom":
            custom = rq.get("customValues") or {}
            try:
                pods = int(custom.get("pods", 0))
            except (TypeError, ValueError) as exc:
                raise ValidationError("Custom quota 'pods' must be a positive integer.") from exc
            if pods <= 0:
                raise ValidationError("Custom quota 'pods' must be greater than 0.")

            req_cpu = str(custom.get("requests.cpu", "")).strip()
            req_mem = str(custom.get("requests.memory", "")).strip()
            lim_cpu = str(custom.get("limits.cpu", "")).strip()
            lim_mem = str(custom.get("limits.memory", "")).strip()
            if not all([req_cpu, req_mem, lim_cpu, lim_mem]):
                raise ValidationError("All custom quota fields are required.")

            rq_clean["mode"] = "custom"
            rq_clean["customValues"] = {
                "pods": pods,
                "requests.cpu": req_cpu,
                "requests.memory": req_mem,
                "limits.cpu": lim_cpu,
                "limits.memory": lim_mem,
            }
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

        bindings.append(
            {
                "name": rb_name,
                "subjectKind": kind,
                "subjectName": subject_name,
                "role": role,
            }
        )

    return {
        "name": name,
        "deleteProtection": delete_protection,
        "resourceQuota": rq_clean,
        "roleBindings": bindings,
    }


def format_project_yaml(spec: dict) -> str:
    lines = [f"  - name: {spec['name']}"]

    if spec["deleteProtection"]:
        lines.extend(
            [
                "    annotations:",
                "      argocd.argoproj.io/sync-options: Delete=false",
            ]
        )

    rq = spec["resourceQuota"]
    lines.append("    resourceQuota:")
    lines.append(f"      enabled: {'true' if rq['enabled'] else 'false'}")
    if rq["enabled"]:
        lines.append("      hard:")
        if rq["mode"] == "preset":
            lines.append(f"        defaultValues: {rq['defaultValues']}")
        else:
            cv = rq["customValues"]
            lines.extend(
                [
                    "        customValues:",
                    f"          pods: {cv['pods']}",
                    f"          requests.cpu: {cv['requests.cpu']}",
                    f"          requests.memory: {cv['requests.memory']}",
                    f"          limits.cpu: {cv['limits.cpu']}",
                    f"          limits.memory: {cv['limits.memory']}",
                ]
            )

    lines.append("    roleBindings:")
    lines.append("      instances:")
    for rb in spec["roleBindings"]:
        lines.extend(
            [
                f"        - name: {rb['name']}",
                "          subjects:",
                f"            - kind: {rb['subjectKind']}",
                f"              name: {_yaml_quote(rb['subjectName'])}",
                "          roleRef:",
                "            kind: ClusterRole",
                f"            name: {rb['role']}",
            ]
        )

    return "\n".join(lines) + "\n"


def append_project_entry(file_path: str, spec: dict) -> None:
    entry = format_project_yaml(spec)

    if os.path.exists(file_path):
        with open(file_path, "r", encoding="utf-8") as fh:
            existing_text = fh.read()
    else:
        existing_text = ""

    if not existing_text.strip():
        with open(file_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("projects:\n" + entry)
        return

    parsed = yaml.safe_load(existing_text) or {}
    projects = parsed.get("projects") if isinstance(parsed, dict) else None
    if isinstance(projects, list):
        for item in projects:
            if isinstance(item, dict) and item.get("name") == spec["name"]:
                raise ValidationError(f"Namespace '{spec['name']}' already exists in values file.")

    if isinstance(parsed, dict) and "projects" not in parsed:
        prefix = "" if existing_text.endswith("\n") else "\n"
        with open(file_path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(prefix + "projects:\n" + entry)
        return

    if re.search(r"^projects:\s*\[\s*\]\s*$", existing_text, flags=re.MULTILINE):
        updated = re.sub(
            r"^projects:\s*\[\s*\]\s*$",
            "projects:\n" + entry.rstrip("\n"),
            existing_text,
            count=1,
            flags=re.MULTILINE,
        )
        if not updated.endswith("\n"):
            updated += "\n"
        with open(file_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(updated)
        return

    prefix = "" if existing_text.endswith("\n") else "\n"
    with open(file_path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(prefix + entry)


@namespaces_bp.route("/namespaces", methods=["GET"])
def namespaces_page():
    return render_template("namespaces.html", active_page="namespaces")


@namespaces_bp.route("/api/namespaces", methods=["POST"])
def create_namespace_pr():
    try:
        spec = validate_payload(request.get_json(silent=True))
        pr = create_gitops_pr(
            branch_prefix=f"feat/namespace-{spec['name']}",
            commit_message=f"feat(namespaces): add {spec['name']}",
            pr_title=f"[Ness] Add namespace {spec['name']}",
            pr_description=f"[Ness] Self-service request to provision OpenShift namespace `{spec['name']}`.",
            modifier_fn=lambda path: append_project_entry(path, spec),
        )
        return jsonify({"status": "ok", "prId": pr["prId"], "prUrl": pr["prUrl"], "namespace": spec["name"]}), 201
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except GitOpsError as exc:
        return jsonify({"error": str(exc)}), 502
    except Exception as exc:
        return jsonify({"error": f"Unexpected server error: {redact_secrets(str(exc))}"}), 500
