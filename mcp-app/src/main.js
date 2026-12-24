import { App, applyDocumentTheme, applyHostStyleVariables } from "@modelcontextprotocol/ext-apps/app-with-deps";

const app = new App({ name: "Home Vault", version: "3.0.0" }, {});

const PRESETS = {
  login: { kind: "login", auth: "basic", actions: ["browser"], label: "Website / service login" },
  token: { kind: "token", auth: "bearer", actions: ["http"], label: "API key / token" },
  cli: { kind: "token", auth: "bearer", actions: ["cli", "http"], label: "CLI / developer token" },
  password: { kind: "password", auth: "bearer", actions: ["file"], label: "Wi-Fi / config password" },
};

const ACTION_META = [
  { id: "browser", label: "Browser login", hint: "Fill & submit password fields in Chrome on pinned hosts" },
  { id: "http", label: "API calls", hint: "Send authenticated HTTP/HTTPS requests to pinned hosts" },
  { id: "cli", label: "CLI env (tool can read value)", hint: "Injects secret as env var — child process can read the value" },
  { id: "file", label: "File export (plaintext file)", hint: "Writes secret into a local file — assistant with file read can see it" },
];

const RECIP_META = [
  { id: "codex", label: "Codex" },
  { id: "claude", label: "Claude Code" },
  { id: "agy", label: "Antigravity" },
  { id: "local", label: "Any program on this Mac (no identity check)" },
];

const state = {
  mode: "manage", // "save" | "manage" | "done" | "phone"
  entries: [],
  passkeyEntries: [],
  lockGen: 0,
  form: {
    name: "",
    preset: "login",
    kind: "login",
    auth: "basic",
    header_name: "",
    hosts: "",
    actions: ["browser"],
    recipients: ["codex", "claude", "agy"],
    reason: "",
    is_update: false,
    expected_rev: null,
  },
  phone: null, // { request_id, url, status, message }
  doneMsg: "",
  error: "",
  busy: false,
  canMessage: false,
  confirmDelete: null,
  confirmLock: false,
};

let pollTimer = null;

function stopPoll() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === "checked" || k === "disabled" || k === "value") node[k] = v;
    else node.setAttribute(k, String(v));
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function parseToolResult(res) {
  if (res?.structuredContent && typeof res.structuredContent === "object") {
    return res.structuredContent;
  }
  const text = res?.content?.[0]?.text || "";
  try {
    return JSON.parse(text);
  } catch {
    return { message: text };
  }
}

async function callAppTool(name, args = {}) {
  const res = await app.callServerTool({ name, arguments: args });
  const data = parseToolResult(res);
  if (res?.isError) {
    throw new Error(data.error || data.message || res?.content?.[0]?.text || "Operation failed.");
  }
  return data;
}

async function refreshList() {
  try {
    const data = await callAppTool("home_vault_app_list", {});
    state.entries = Array.isArray(data.local) ? data.local : [];
    state.passkeyEntries = Array.isArray(data.passkey) ? data.passkey : [];
    state.ram = data.ram || null;
    if (typeof data.lock_gen === "number") state.lockGen = data.lock_gen;
  } catch (err) {
    state.error = err.message;
  }
  render();
}

function inferPreset(kind, actions) {
  if (kind === "login") return "login";
  if (Array.isArray(actions) && actions.includes("cli")) return "cli";
  if (kind === "password" || (Array.isArray(actions) && actions.includes("file") && !actions.includes("http"))) return "password";
  return "token";
}

function loadSavePayload(sc) {
  stopPoll();
  state.error = "";
  state.phone = null;
  if (!sc || sc.view === "manage") {
    state.mode = "manage";
    if (Array.isArray(sc?.local)) state.entries = sc.local;
    if (Array.isArray(sc?.passkey)) state.passkeyEntries = sc.passkey;
    if (typeof sc?.lock_gen === "number") state.lockGen = sc.lock_gen;
    render();
    refreshList();
    return;
  }
  const kind = sc.kind || "token";
  const actions = Array.isArray(sc.actions) && sc.actions.length ? sc.actions : (PRESETS[kind]?.actions || ["http"]);
  state.mode = "save";
  if (typeof sc.lock_gen === "number") state.lockGen = sc.lock_gen;
  state.form = {
    name: sc.name || "",
    preset: inferPreset(kind, actions),
    kind,
    auth: sc.auth || (kind === "login" ? "basic" : "bearer"),
    header_name: sc.header_name || "",
    hosts: Array.isArray(sc.hosts) ? sc.hosts.join(", ") : (sc.host || sc.hosts || ""),
    actions: [...actions],
    recipients: Array.isArray(sc.recipients)
      ? sc.recipients.map((r) => (typeof r === "string" ? r : (r?.enabled ? r.id : null))).filter(Boolean)
      : ["codex", "claude", "agy"],
    reason: sc.reason || "",
    is_update: !!sc.is_update,
    expected_rev: typeof sc.rev === "number" ? sc.rev : null,
    request_id: sc.request_id || "",
  };
  if (sc.phone_url) {
    state.mode = "phone";
    state.phone = { request_id: sc.request_id || "", url: sc.phone_url, status: "pending", message: "Open on your iPhone with Tailscale connected." };
    startPhonePoll();
  }
  render();
}

function startPhonePoll() {
  stopPoll();
  if (!state.phone?.request_id) return;
  pollTimer = setInterval(async () => {
    try {
      const st = await callAppTool("home_vault_app_status", { request_id: state.phone.request_id });
      if (st.status === "saved") {
        stopPoll();
        state.mode = "done";
        state.doneMsg = st.message || `Saved '${state.form.name}' from your iPhone.`;
        render();
        if (state.canMessage) {
          app.sendMessage({ role: "user", content: [{ type: "text", text: `Saved '${state.form.name}' in Home Vault — go ahead and continue.` }] }).catch(() => {});
        }
      } else if (st.status === "expired" || st.status === "cancelled" || st.status === "failed") {
        stopPoll();
        state.phone.status = st.status;
        state.phone.message = st.message || `Phone link ${st.status}.`;
        render();
      }
    } catch {
      // Keep polling transiently
    }
  }, 2000);
}

async function handleSaveSubmit(e) {
  e.preventDefault();
  if (state.busy) return;
  const f = state.form;
  const nameInput = document.getElementById("hv-name");
  const userInput = document.getElementById("hv-user");
  const secretInput = document.getElementById("hv-secret");
  const hostsInput = document.getElementById("hv-hosts");
  const hdrInput = document.getElementById("hv-header");
  const name = (nameInput ? nameInput.value : f.name).trim().toLowerCase();
  const username = userInput ? userInput.value : "";
  const secret = secretInput ? secretInput.value : "";
  const hosts = hostsInput ? hostsInput.value.trim() : f.hosts;
  const headerName = hdrInput ? hdrInput.value.trim() : f.header_name;

  const hostsArr = hosts ? hosts.split(/[\s,]+/).filter(Boolean) : [];
  if (!/^[a-z][a-z0-9-]{0,39}$/.test(name)) {
    state.error = "Label must be lowercase letters, numbers, or hyphens (e.g. home-assistant).";
    render();
    return;
  }
  if (!f.is_update && !secret) {
    state.error = "Enter a password or token.";
    render();
    return;
  }
  if ((f.actions.includes("browser") || f.actions.includes("http")) && hostsArr.length === 0) {
    state.error = "Enter at least one allowed host/website for Browser login or API calls.";
    render();
    return;
  }

  state.busy = true;
  state.error = "";
  render();
  try {
    const args = {
      name,
      kind: f.kind,
      auth: f.auth,
      header_name: headerName,
      hosts: hostsArr,
      actions: f.actions,
      recipients: f.recipients,
      note: f.reason && f.reason !== "__manage__" ? f.reason : "",
      expected_lock_gen: state.lockGen,
    };
    if (f.expected_rev !== null) args.expected_rev = f.expected_rev;
    if (f.request_id) args.request_id = f.request_id;
    if (secret) args.secret = secret;
    if (username) args.username = username;

    const res = await callAppTool("home_vault_app_save", args);
    if (secretInput) secretInput.value = "";
    if (userInput) userInput.value = "";
    state.busy = false;
    state.form.name = name;
    state.doneMsg = res.message || `Saved '${name}' in Home Vault.`;
    state.mode = "done";
    render();
    if (state.canMessage && f.reason !== "__manage__") {
      app.sendMessage({ role: "user", content: [{ type: "text", text: `Saved '${name}' in Home Vault — go ahead and continue.` }] }).catch(() => {});
    }
  } catch (err) {
    state.busy = false;
    state.error = err.message;
    render();
  }
}

async function handlePhoneSwitch() {
  if (state.busy) return;
  const f = state.form;
  const nameInput = document.getElementById("hv-name");
  const hostsInput = document.getElementById("hv-hosts");
  const name = (nameInput ? nameInput.value : f.name).trim().toLowerCase();
  const hosts = hostsInput ? hostsInput.value.trim() : f.hosts;
  if (!/^[a-z][a-z0-9-]{0,39}$/.test(name)) {
    state.error = "Enter a valid lowercase label first (e.g. home-assistant).";
    render();
    return;
  }
  state.busy = true;
  state.error = "";
  render();
  try {
    const hostsArr = hosts ? hosts.split(/[\s,]+/).filter(Boolean) : [];
    const res = await callAppTool("home_vault_app_phone_link", {
      name,
      kind: f.kind,
      hosts: hostsArr,
      actions: f.actions,
      recipients: f.recipients,
      reason: f.reason && f.reason !== "__manage__" ? f.reason : "",
    });
    state.busy = false;
    state.form.name = name;
    state.mode = "phone";
    state.phone = {
      request_id: res.request_id || "",
      url: res.url || "",
      status: "pending",
      message: "Open this private link on your iPhone (Tailscale connected) and confirm with Face ID.",
    };
    render();
    startPhonePoll();
  } catch (err) {
    state.busy = false;
    state.error = err.message;
    render();
  }
}

function renderHeader(subtitle) {
  return el("div", { class: "hv-head" },
    el("div", { class: "hv-brand" },
      el("span", { class: "hv-icon", "aria-hidden": "true" }, "🔐"),
      el("div", {},
        el("div", { class: "hv-title" }, "Home Vault"),
        subtitle ? el("div", { class: "hv-sub" }, subtitle) : null
      )
    ),
    state.mode !== "manage"
      ? el("button", { type: "button", class: "hv-btn-ghost", onClick: () => { stopPoll(); state.mode = "manage"; state.error = ""; refreshList(); } }, "Manage all")
      : el("button", { type: "button", class: "hv-btn-primary hv-btn-sm", onClick: () => {
          state.form = { name: "", preset: "login", kind: "login", auth: "basic", header_name: "", hosts: "", actions: ["browser"], recipients: ["codex", "claude", "agy"], reason: "__manage__", is_update: false, expected_rev: null };
          state.mode = "save"; state.error = ""; render();
        } }, "+ Add secret")
  );
}

function renderSaveView() {
  const f = state.form;
  const needsUser = f.kind === "login" || f.auth === "basic";
  return el("form", { class: "hv-card", onSubmit: handleSaveSubmit },
    renderHeader(f.is_update ? `Update '${f.name}'` : (f.name ? `Save '${f.name}'` : "Save a credential")),
    f.reason && f.reason !== "__manage__" ? el("p", { class: "hv-reason" }, f.reason) : null,
    el("p", { class: "hv-note" }, "Entered directly in this isolated Home Vault panel — never sent to chat or model history."),
    el("div", { class: "hv-grid" },
      el("label", { class: "hv-field" },
        el("span", {}, "Label"),
        el("input", { id: "hv-name", type: "text", value: f.name, placeholder: "e.g. home-assistant", disabled: f.is_update || state.busy, autocomplete: "off", spellcheck: "false" })
      ),
      el("label", { class: "hv-field" },
        el("span", {}, "Use case"),
        el("select", {
          value: f.preset,
          disabled: state.busy,
          onChange: (e) => {
            const p = PRESETS[e.target.value];
            f.preset = e.target.value;
            f.kind = p.kind;
            f.auth = p.auth;
            f.actions = [...p.actions];
            render();
          }
        }, Object.entries(PRESETS).map(([k, p]) => el("option", { value: k, selected: f.preset === k }, p.label)))
      )
    ),
    needsUser ? el("label", { class: "hv-field" },
      el("span", {}, "Username / email"),
      el("input", { id: "hv-user", type: "text", placeholder: "you@example.com", disabled: state.busy, autocomplete: "off", spellcheck: "false" })
    ) : null,
    el("label", { class: "hv-field" },
      el("span", {}, f.kind === "token" ? "API token / key" : "Password / secret"),
      el("input", { id: "hv-secret", type: "password", placeholder: f.is_update ? "Leave blank to keep existing secret" : "Paste or type securely", disabled: state.busy, autocomplete: "off", spellcheck: "false" })
    ),
    el("label", { class: "hv-field" },
      el("span", {}, "Allowed website / host(s)"),
      el("input", { id: "hv-hosts", type: "text", value: f.hosts, placeholder: "e.g. homeassistant.local:8123, api.example.com", disabled: state.busy, autocomplete: "off", spellcheck: "false" }),
      el("small", { class: "hv-hint" }, "Required for browser login & API calls. Leave blank for Wi-Fi / CLI / file-only secrets.")
    ),
    f.actions.includes("http") ? el("details", { class: "hv-details", open: f.auth === "header" },
      el("summary", {}, "HTTP auth header"),
      el("div", { class: "hv-grid" },
        el("label", { class: "hv-field" },
          el("span", {}, "Mode"),
          el("select", { value: f.auth, disabled: state.busy, onChange: (e) => { f.auth = e.target.value; render(); } },
            el("option", { value: "bearer", selected: f.auth === "bearer" }, "Bearer token"),
            el("option", { value: "basic", selected: f.auth === "basic" }, "Basic (user:pass)"),
            el("option", { value: "header", selected: f.auth === "header" }, "Custom header")
          )
        ),
        f.auth === "header" ? el("label", { class: "hv-field" },
          el("span", {}, "Header name"),
          el("input", { id: "hv-header", type: "text", value: f.header_name, placeholder: "X-API-Key", disabled: state.busy })
        ) : null
      )
    ) : null,
    el("div", { class: "hv-section" },
      el("div", { class: "hv-section-title" }, "Allowed actions"),
      el("div", { class: "hv-chips" }, ACTION_META.map((a) =>
        el("label", { class: "hv-chip" + (f.actions.includes(a.id) ? " on" : ""), title: a.hint },
          el("input", {
            type: "checkbox",
            checked: f.actions.includes(a.id),
            disabled: state.busy,
            onChange: (e) => {
              if (e.target.checked && !f.actions.includes(a.id)) f.actions.push(a.id);
              else if (!e.target.checked) f.actions = f.actions.filter((x) => x !== a.id);
              render();
            }
          }),
          a.label
        )
      ))
    ),
    el("div", { class: "hv-section" },
      el("div", { class: "hv-section-title" }, "Share with assistants"),
      el("div", { class: "hv-chips" }, RECIP_META.map((r) =>
        el("label", { class: "hv-chip" + (f.recipients.includes(r.id) ? " on" : "") },
          el("input", {
            type: "checkbox",
            checked: f.recipients.includes(r.id),
            disabled: state.busy,
            onChange: (e) => {
              if (e.target.checked && !f.recipients.includes(r.id)) f.recipients.push(r.id);
              else if (!e.target.checked) f.recipients = f.recipients.filter((x) => x !== r.id);
              render();
            }
          }),
          r.label
        )
      ))
    ),
    state.error ? el("div", { class: "hv-error" }, state.error) : null,
    el("div", { class: "hv-actions" },
      el("button", { type: "submit", class: "hv-btn-primary", disabled: state.busy }, state.busy ? "Saving…" : (f.is_update ? "Save changes" : "Save securely")),
      el("button", { type: "button", class: "hv-btn-secondary", disabled: state.busy, onClick: handlePhoneSwitch }, "Enter on iPhone")
    )
  );
}

function renderPhoneView() {
  const p = state.phone || {};
  return el("div", { class: "hv-card" },
    renderHeader(`Save '${state.form.name}' on iPhone`),
    el("p", { class: "hv-note" }, p.message || "Open the link below on your registered iPhone."),
    p.url ? el("div", { class: "hv-link-box" },
      el("code", {}, p.url),
      el("div", { class: "hv-actions" },
        el("button", { type: "button", class: "hv-btn-primary", onClick: () => navigator.clipboard?.writeText(p.url).catch(() => {}) }, "Copy link"),
        el("button", { type: "button", class: "hv-btn-ghost", onClick: () => { stopPoll(); state.mode = "save"; render(); } }, "Back to Mac form")
      )
    ) : null,
    el("div", { class: "hv-status-pill" }, p.status === "pending" ? "Waiting for iPhone save…" : `Status: ${p.status}`)
  );
}

function renderDoneView() {
  return el("div", { class: "hv-card hv-done" },
    renderHeader("Saved"),
    el("div", { class: "hv-ok" }, "✓ " + state.doneMsg),
    el("p", { class: "hv-note" }, "Stored encrypted locally. Approved assistants can reuse it going forward without asking again.")
  );
}

async function triggerRamUnlock(action, mode) {
  state.busy = true;
  state.error = "";
  render();
  try {
    const res = await callAppTool("home_vault_app_unlock", { action, mode });
    if (res.already_unlocked) {
      await refreshList();
      return;
    }
    state.ramLink = { action, mode, url: res.url, request_id: res.request_id, status: "pending" };
    stopPoll();
    if (res.request_id) {
      pollTimer = setInterval(async () => {
        try {
          const st = await callAppTool("home_vault_app_status", { request_id: res.request_id });
          if (st.status !== "pending") {
            stopPoll();
            state.ramLink = null;
            await refreshList();
          }
        } catch {}
      }, 1500);
    }
  } catch (e) {
    state.error = e.message;
  } finally {
    state.busy = false;
    render();
  }
}

function renderRamBanner() {
  const ram = state.ram;
  if (!ram) return null;
  const link = state.ramLink;
  if (link) {
    return el("div", { class: "hv-link-box" },
      el("div", { class: "hv-section-title" }, link.mode === "phone" ? "Open on your iPhone (Tailscale)" : "Complete in your Mac browser"),
      el("code", {}, link.url),
      el("div", { class: "hv-actions" },
        el("button", { type: "button", class: "hv-btn-primary hv-btn-xs", onClick: () => navigator.clipboard?.writeText(link.url).catch(() => {}) }, "Copy link"),
        el("button", { type: "button", class: "hv-btn-ghost hv-btn-xs", onClick: () => { stopPoll(); state.ramLink = null; refreshList(); } }, "Done / Refresh")
      )
    );
  }
  if (!ram.sealed) {
    return el("div", { class: "hv-row" },
      el("div", { class: "hv-row-main" },
        el("div", { class: "hv-row-name" }, "Encryption", el("span", { class: "hv-badge" }, "Disk keys")),
        el("div", { class: "hv-row-meta" }, "Upgrade to RAM-only mode so zero key files stay on disk.")
      ),
      el("div", { class: "hv-row-btns" },
        el("button", { type: "button", class: "hv-btn-primary hv-btn-xs", disabled: state.busy, onClick: () => triggerRamUnlock("setup", "local") }, "Enable (Touch ID)"),
        el("button", { type: "button", class: "hv-btn-ghost hv-btn-xs", disabled: state.busy, onClick: () => triggerRamUnlock("setup", "phone") }, "iPhone")
      )
    );
  }
  if (!ram.unlocked) {
    return el("div", { class: "hv-row" },
      el("div", { class: "hv-row-main" },
        el("div", { class: "hv-row-name" }, "RAM-Only Vault", el("span", { class: "hv-badge warn" }, "Locked")),
        el("div", { class: "hv-row-meta" }, "Zero keys on disk. Unlock once per reboot.")
      ),
      el("div", { class: "hv-row-btns" },
        el("button", { type: "button", class: "hv-btn-primary hv-btn-xs", disabled: state.busy, onClick: () => triggerRamUnlock("unlock", "local") }, "Unlock (Mac)"),
        el("button", { type: "button", class: "hv-btn-ghost hv-btn-xs", disabled: state.busy, onClick: () => triggerRamUnlock("unlock", "phone") }, "iPhone")
      )
    );
  }
  return el("div", { class: "hv-row" },
    el("div", { class: "hv-row-main" },
      el("div", { class: "hv-row-name" }, "RAM-Only Vault", el("span", { class: "hv-badge ok" }, "Unlocked")),
      el("div", { class: "hv-row-meta" }, `Master key in RAM only · ${(ram.slots || []).length} unlock method(s)`)
    ),
    el("div", { class: "hv-row-btns" },
      el("button", { type: "button", class: "hv-btn-ghost hv-btn-xs", disabled: state.busy, onClick: () => triggerRamUnlock("add-device", "phone") }, "+ iPhone"),
      el("button", { type: "button", class: "hv-btn-ghost hv-btn-xs", disabled: state.busy, onClick: async () => {
        try { await callAppTool("home_vault_app_lock_session", {}); await refreshList(); }
        catch (e) { state.error = e.message; render(); }
      } }, "Lock RAM")
    )
  );
}

function renderManageView() {
  const allLocal = state.entries;
  const allPasskey = state.passkeyEntries;
  return el("div", { class: "hv-card" },
    renderHeader(`${allLocal.length + allPasskey.length} saved credential${allLocal.length + allPasskey.length === 1 ? "" : "s"}`),
    renderRamBanner(),
    state.error ? el("div", { class: "hv-error" }, state.error) : null,
    allLocal.length === 0 && allPasskey.length === 0
      ? el("p", { class: "hv-note" }, "No credentials saved yet. Click '+ Add secret' or ask an agent to save one.")
      : el("div", { class: "hv-list" },
          ...allLocal.map((item) =>
            el("div", { class: "hv-row" },
              el("div", { class: "hv-row-main" },
                el("div", { class: "hv-row-name" },
                  item.name,
                  el("span", { class: "hv-badge " + (item.paused ? "warn" : "ok") }, item.paused ? "Paused" : "Ready")
                ),
                el("div", { class: "hv-row-meta" },
                  (item.hosts?.length ? item.hosts.join(", ") : "No network host") +
                  " · " + (item.actions?.join(", ") || "none") +
                  " · " + (item.recipients?.length ? item.recipients.join(", ") : "private")
                )
              ),
              el("div", { class: "hv-row-btns" },
                el("button", { type: "button", class: "hv-btn-ghost hv-btn-xs", onClick: () => {
                  loadSavePayload({ ...item, is_update: true, reason: "__manage__", lock_gen: state.lockGen });
                } }, "Edit"),
                el("button", { type: "button", class: "hv-btn-danger hv-btn-xs", onClick: async () => {
                  if (state.confirmDelete !== item.name) { state.confirmDelete = item.name; render(); return; }
                  state.confirmDelete = null;
                  try { await callAppTool("home_vault_app_delete", { name: item.name }); refreshList(); }
                  catch (e) { state.error = e.message; render(); }
                } }, state.confirmDelete === item.name ? "Confirm delete?" : "Delete")
              )
            )
          ),
          ...allPasskey.map((item) =>
            el("div", { class: "hv-row" },
              el("div", { class: "hv-row-main" },
                el("div", { class: "hv-row-name" },
                  item.name,
                  el("span", { class: "hv-badge" }, "Passkey")
                ),
                el("div", { class: "hv-row-meta" }, `${item.action || "private"} · ${item.status || "locked"}`)
              )
            )
          )
        ),
    el("div", { class: "hv-foot-bar" },
      el("button", { type: "button", class: "hv-btn-ghost hv-btn-sm", onClick: refreshList }, "Refresh"),
      el("button", { type: "button", class: "hv-btn-danger hv-btn-sm", onClick: async () => {
        if (!state.confirmLock) { state.confirmLock = true; render(); return; }
        state.confirmLock = false;
        try { await callAppTool("home_vault_app_lock", {}); refreshList(); }
        catch (e) { state.error = e.message; render(); }
      } }, state.confirmLock ? "Confirm lock all?" : "Lock vault")
    )
  );
}

function render() {
  const root = document.getElementById("root");
  root.innerHTML = "";
  if (state.mode === "save") root.appendChild(renderSaveView());
  else if (state.mode === "phone") root.appendChild(renderPhoneView());
  else if (state.mode === "done") root.appendChild(renderDoneView());
  else root.appendChild(renderManageView());
}

app.ontoolinput = ({ arguments: args }) => {
  if (args && args.name) {
    loadSavePayload({
      view: "save",
      name: args.name,
      kind: args.kind || "token",
      auth: args.auth || "",
      header_name: args.header_name || "",
      host: args.host || "",
      actions: args.actions,
      reason: args.reason || "",
    });
  }
};

app.ontoolresult = (result) => {
  const sc = parseToolResult(result);
  loadSavePayload(sc);
};

app.onhostcontextchanged = (ctx) => {
  if (ctx?.theme) applyDocumentTheme(ctx.theme);
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
};

(async () => {
  render();
  try {
    await app.connect();
    const ctx = app.getHostContext();
    if (ctx?.theme) applyDocumentTheme(ctx.theme);
    if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
    state.canMessage = !!app.getHostCapabilities()?.message;
    if (state.mode === "manage") await refreshList();
  } catch (err) {
    state.error = "Unable to connect to Home Vault host.";
    render();
  }
})();
