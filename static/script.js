(() => {
  const DNS_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
  const CUSTOM_DEFAULTS = { "c-pods": "20", "c-req-cpu": "4", "c-req-mem": "4Gi", "c-lim-cpu": "8", "c-lim-mem": "8Gi" };
  const $ = (id) => document.getElementById(id);
  const state = { quotaMode: "preset", presetSize: "s", rawYaml: "", submitting: false, nameTouched: false, userTouched: false };
  const el = {
    form: $("ns-form"), username: $("username"), usernameHint: $("username-hint"), cluster: $("cluster"),
    name: $("ns-name"), nameHint: $("name-hint"), delProt: $("delete-protection"),
    rqEnabled: $("rq-enabled"), rqBody: $("rq-body"), segmented: document.querySelector(".segmented"),
    presetPanel: $("preset-panel"), customPanel: $("custom-panel"), rbList: $("rb-list"),
    addRbBtn: $("add-rb-btn"), preview: $("yaml-preview"), copyBtn: $("copy-btn"), submitBtn: $("submit-btn"), feedback: $("feedback"),
  };
  const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const quoteYaml = (s) => `"${String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  const autoRbName = (ns, subj, role) => {
    const base = String(ns || "").replace(/^ns-/, "") || ns;
    const slug = String(subj || "").replace(/(?:\s*-\s*)?\b(?:non[\s-]+interactive|ni)\b|\bteam\b/gi, " ").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
    return (slug ? [base, slug, role] : [base, role]).join("-").slice(0, 63).replace(/-+$/g, "");
  };
  const isNameValid = () => { const v = el.name.value.trim(); return v.length > 0 && v.length <= 63 && DNS_RE.test(v); };
  const isUserValid = () => el.username.value.trim().length > 0;
  const updateSubmit = () => { el.submitBtn.disabled = state.submitting || !isNameValid() || !isUserValid(); };
  const validateUser = () => {
    const ok = isUserValid();
    el.username.classList.toggle("invalid", state.userTouched && !ok);
    el.usernameHint.className = state.userTouched && !ok ? "hint hint-warn" : "hint";
    el.usernameHint.textContent = state.userTouched && !ok ? "יש להזין שם משתמש." : "יוצג כפותח הבקשה ב-PR וב-Git commit.";
    updateSubmit(); return ok;
  };
  const validateName = () => {
    const v = el.name.value.trim(), ok = isNameValid();
    el.name.classList.toggle("invalid", v ? !ok : state.nameTouched);
    el.nameHint.className = v ? (ok ? "hint hint-ok" : "hint hint-warn") : (state.nameTouched ? "hint hint-warn" : "hint");
    el.nameHint.textContent = v
      ? (ok ? "✓ שם Namespace תקין." : "✕ מותר רק אותיות קטנות (a-z), ספרות ומקפים פנימיים (עד 63 תווים).")
      : (state.nameTouched ? "יש להזין שם Namespace תקין (אותיות קטנות, ספרות ומקפים)." : "באנגלית, ספרות ומקפים בלבד ועד 63 תווים.");
    updateSubmit(); return ok;
  };
  const syncRowName = (row) => {
    const inp = row.querySelector(".rb-name");
    if (inp.dataset.custom !== "true") inp.value = autoRbName(el.name.value.trim() || "ns-test", row.querySelector(".rb-subject").value.trim(), row.querySelector(".rb-role").value);
  };

  const collectPayload = () => ({
    username: el.username.value.trim(), cluster: el.cluster.value, name: el.name.value.trim(), deleteProtection: el.delProt.checked,
    resourceQuota: !el.rqEnabled.checked ? { enabled: false } : state.quotaMode === "preset"
      ? { enabled: true, mode: "preset", defaultValues: state.presetSize }
      : { enabled: true, mode: "custom", customValues: { pods: Number($("c-pods").value) || 0, "requests.cpu": $("c-req-cpu").value.trim(), "requests.memory": $("c-req-mem").value.trim(), "limits.cpu": $("c-lim-cpu").value.trim(), "limits.memory": $("c-lim-mem").value.trim() } },
    roleBindings: [...el.rbList.querySelectorAll(".rb-row")].map((r) => ({
      name: r.querySelector(".rb-name").value.trim(), subjectKind: r.querySelector(".rb-kind").value,
      subjectName: r.querySelector(".rb-subject").value.trim(), role: r.querySelector(".rb-role").value,
    })),
  });

  const buildYaml = ({ name, deleteProtection, resourceQuota: rq, roleBindings }) => {
    const ns = name || "ns-test", lines = [`  - name: ${ns}`];
    if (deleteProtection) lines.push("    annotations:", "      argocd.argoproj.io/sync-options: Delete=false");
    lines.push("    resourceQuota:", `      enabled: ${rq.enabled}`);
    if (rq.enabled) lines.push("      hard:", ...(rq.mode === "preset" ? [`        defaultValues: ${rq.defaultValues}`] : ["        customValues:", ...Object.entries(rq.customValues).map(([k, v]) => `          ${k}: ${v}`)]));
    lines.push("    roleBindings:", "      instances:");
    roleBindings.forEach((rb) => lines.push(
      `        - name: ${rb.name || autoRbName(ns, rb.subjectName, rb.role)}`,
      "          subjects:", `            - kind: ${rb.subjectKind}`, `              name: ${quoteYaml(rb.subjectName || "Test Group")}`,
      "          roleRef:", "            kind: ClusterRole", `            name: ${rb.role}`
    ));
    return lines.join("\n");
  };

  const highlightYaml = (raw) => raw.split("\n").map((line) => {
    const m = line.match(/^(\s*)(-\s+)?([^:\n]+)(:)(.*)$/);
    if (!m) return esc(line);
    const [, ws, dash, key, colon, val] = m;
    const cls = /^\s*"/.test(val) ? "yv-str" : /^\s*(true|false|\d+)$/.test(val) ? "yv-lit" : "yv-val";
    return `${ws.replace(/  /g, '<span class="yi">  </span>')}${dash ? `<span class="yd">${esc(dash)}</span>` : ""}<span class="yk">${esc(key)}</span>${colon}<span class="${cls}">${esc(val)}</span>`;
  }).join("\n");

  const renderPreview = () => { state.rawYaml = buildYaml(collectPayload()); el.preview.innerHTML = highlightYaml(state.rawYaml); };
  const showFeedback = (type, html) => { el.feedback.className = `alert alert-${type}`; el.feedback.innerHTML = `<div class="alert-body">${html}</div><button type="button" class="alert-close" aria-label="סגירה">✕</button>`; };
  const setQuotaMode = (mode) => {
    state.quotaMode = mode;
    el.segmented.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
    el.presetPanel.classList.toggle("hidden", mode !== "preset"); el.customPanel.classList.toggle("hidden", mode !== "custom");
  };
  const addRoleRow = () => {
    const row = document.createElement("div"); row.className = "rb-row";
    row.innerHTML = `<select class="rb-kind" dir="ltr" aria-label="סוג"><option value="Group" selected>Group</option><option value="User">User</option></select><input class="rb-subject" type="text" list="sso-groups" placeholder="Test Group"><select class="rb-role" dir="ltr" aria-label="תפקיד"><option value="infra-view" selected>infra-view</option><option value="admin">admin</option></select><input class="rb-name" type="text" dir="ltr" value="${autoRbName(el.name.value.trim() || "ns-test", "", "infra-view")}" title="מזהה הרשאה"><button type="button" class="btn-icon rb-remove" title="הסרה">✕</button>`;
    el.rbList.appendChild(row); renderPreview();
  };
  const resetForm = () => {
    if (!el.username.readOnly) el.username.value = "";
    el.cluster.selectedIndex = 0; el.name.value = ""; state.userTouched = state.nameTouched = false;
    el.delProt.checked = el.rqEnabled.checked = true;
    el.rqBody.classList.remove("hidden"); setQuotaMode("preset"); state.presetSize = "s";
    el.presetPanel.querySelectorAll(".size-card").forEach((c) => c.classList.toggle("active", c.dataset.size === "s"));
    Object.entries(CUSTOM_DEFAULTS).forEach(([id, val]) => { $(id).value = val; });
    el.rbList.innerHTML = ""; addRoleRow(); el.feedback.classList.add("hidden"); validateUser(); validateName(); el.username.focus();
  };

  el.username.addEventListener("input", () => { state.userTouched = true; validateUser(); renderPreview(); });
  el.name.addEventListener("input", () => { state.nameTouched = true; validateName(); el.rbList.querySelectorAll(".rb-row").forEach(syncRowName); renderPreview(); });
  el.delProt.addEventListener("change", renderPreview);
  el.rqEnabled.addEventListener("change", () => { el.rqBody.classList.toggle("hidden", !el.rqEnabled.checked); renderPreview(); });
  el.customPanel.addEventListener("input", renderPreview);
  el.addRbBtn.addEventListener("click", addRoleRow);
  el.segmented.addEventListener("click", ({ target }) => { const b = target.closest(".seg-btn"); if (b) { setQuotaMode(b.dataset.mode); renderPreview(); } });
  el.presetPanel.addEventListener("click", ({ target }) => { const c = target.closest(".size-card"); if (!c) return; state.presetSize = c.dataset.size; el.presetPanel.querySelectorAll(".size-card").forEach((x) => x.classList.toggle("active", x === c)); renderPreview(); });
  el.rbList.addEventListener("input", ({ target }) => { const r = target.closest(".rb-row"); if (!r) return; if (target.classList.contains("rb-name")) target.dataset.custom = target.value.trim() ? "true" : "false"; else if (target.classList.contains("rb-subject")) syncRowName(r); renderPreview(); });
  el.rbList.addEventListener("change", ({ target }) => {
    const r = target.closest(".rb-row"); if (!r) return;
    if (target.classList.contains("rb-role")) syncRowName(r);
    else if (target.classList.contains("rb-kind")) target.value === "Group" ? r.querySelector(".rb-subject").setAttribute("list", "sso-groups") : r.querySelector(".rb-subject").removeAttribute("list");
    renderPreview();
  });
  el.rbList.addEventListener("click", ({ target }) => { if (target.closest(".rb-remove") && el.rbList.children.length > 1) { target.closest(".rb-row").remove(); renderPreview(); } });
  el.feedback.addEventListener("click", ({ target }) => { if (target.closest(".alert-close")) el.feedback.classList.add("hidden"); else if (target.closest("#reset-btn")) resetForm(); });

  let copyTimer;
  el.copyBtn.addEventListener("click", async () => { try { await navigator.clipboard.writeText(state.rawYaml); clearTimeout(copyTimer); el.copyBtn.textContent = "הועתק! ✓"; copyTimer = setTimeout(() => (el.copyBtn.textContent = "העתקה"), 2000); } catch (_) {} });
  el.form.addEventListener("submit", async (e) => {
    e.preventDefault(); if (state.submitting) return;
    state.userTouched = state.nameTouched = true;
    if (!validateUser()) return el.username.focus();
    if (!validateName()) return el.name.focus();
    const payload = collectPayload();
    if (payload.roleBindings.some((rb) => !rb.subjectName)) return showFeedback("error", "<strong>✕ שגיאת ולידציה:</strong> יש למלא שם קבוצה או משתמש בכל שורת הרשאה.");
    state.submitting = true; updateSubmit(); el.submitBtn.classList.add("loading");
    el.submitBtn.textContent = "מכין את ה-Namespace... ☕"; el.feedback.classList.add("hidden");
    try {
      const res = await fetch("/api/namespaces", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
      if (res.status === 401) return (window.location.href = "/login");
      const body = await res.json();
      if (!res.ok) showFeedback("error", `<strong>✕ הבקשה נכשלה:</strong> ${esc(body.error || "שגיאה לא ידועה.")}`);
      else { const pr = body.data || body; showFeedback("success", `<strong>✓ ${pr.prId ? `Pull Request #${esc(pr.prId)}` : "Pull Request"} נוצר בהצלחה!</strong> <a href="${esc(pr.prUrl)}" target="_blank" rel="noopener noreferrer">צפייה ב-PR ב-Azure DevOps ◂</a><button type="button" id="reset-btn" class="btn-reset">יצירת Namespace נוסף</button>`); }
    } catch (err) { showFeedback("error", `<strong>✕ שגיאת תקשורת:</strong> ${esc(err.message)}`); }
    finally { state.submitting = false; el.submitBtn.classList.remove("loading"); el.submitBtn.textContent = "פתיחת Pull Request ◂"; updateSubmit(); }
  });
  addRoleRow(); validateUser(); validateName();
})();
