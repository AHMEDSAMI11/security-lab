/* security-lab :: control room — vanilla JS front-end (no frameworks). */
"use strict";

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

let STATE = null;
let MODULES = [];
let ES = null;                 // EventSource for the terminal
let jobTimer = null;           // duration ticker
let detectTimer = null;
let currentDir = "logs";
let currentPath = "";

/* ---------- tiny helpers ---------- */
function toast(msg, cls = "") {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast " + cls;
  clearTimeout(t._h);
  t._h = setTimeout(() => t.classList.add("hidden"), 4200);
}

async function api(url, opts) {
  const r = await fetch(url, opts);
  let body = {};
  try { body = await r.json(); } catch { body = { error: `HTTP ${r.status}` }; }
  if (!r.ok) throw new Error(body.error || `HTTP ${r.status}`);
  return body;
}

function fmtSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}
function fmtTime(ts) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleTimeString();
}
function fmtDur(s) {
  if (s == null) return "—";
  const m = Math.floor(s / 60), sec = Math.floor(s % 60);
  return m ? `${m}m ${sec}s` : `${sec}s`;
}

/* ANSI SGR -> spans (scripts emit the lib.sh palette) */
const ANSI = { 30: "c30", 31: "c31", 32: "c32", 33: "c33", 34: "c34", 35: "c35", 36: "c36" };
function esc(s) { return s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function ansiToHtml(raw) {
  let out = "", open = 0;
  for (const part of esc(raw).split("\x1b[")) {
    const m = part.match(/^([0-9;]+)m/);
    if (!m) { out += part; continue; }
    const codes = m[1].split(";").map(Number);
    out += part.slice(m[0].length);
    for (const c of codes) {
      if (c === 0) { out += "</span>".repeat(open); open = 0; }
      else if (c === 1) { out += '<span class="c1">'; open++; }
      else if (ANSI[c]) { out += `<span class="${ANSI[c]}">`; open++; }
    }
  }
  return out + "</span>".repeat(open);
}

/* ---------- tabs ---------- */
function showTab(name) {
  $$("#tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  $$(".tab").forEach(t => t.classList.toggle("active", t.id === "tab-" + name));
  if (name === "detection") { refreshDetect(); detectTimer = setInterval(refreshDetect, 10000); }
  else if (detectTimer) { clearInterval(detectTimer); detectTimer = null; }
  if (name === "files") listFiles(currentDir, currentPath);
}
$("#tabs").addEventListener("click", e => { if (e.target.dataset.tab) showTab(e.target.dataset.tab); });

/* ---------- dashboard rendering ---------- */
function chipForGuard(g) {
  const el = $("#chip-guard");
  el.className = "chip " + (g.ok ? "ok" : "bad");
  el.textContent = g.ok ? `guard OK · ${g.target}` : `guard BLOCKED`;
  el.title = g.reason;
}
function chipForJob(job) {
  const el = $("#chip-job");
  if (!job || job.status !== "running") { el.className = "chip"; el.textContent = "idle"; return; }
  el.className = "chip run";
  el.textContent = `running · ${job.label}`;
  el.onclick = () => showTab("terminal");
}
function renderStatus() {
  const s = STATE, r = s.resolved, c = s.config;
  const cells = [
    ["target", c.TARGET_IP || "unset", !c.TARGET_IP],
    ["lab net", c.LAB_NET || "auto (derived)", false],
    ["attacker", `${r.iface || "?"} · ${r.attacker_ip || "?"}`, false],
    ["gateway", r.gateway || "auto", false],
    ["scope entries", (s.scope.entries || []).length ? s.scope.entries.length + " hosts" : "empty", !s.scope.entries.length],
    ["ssh target", `${c.SSH_USER || "msfadmin"}@${c.TARGET_IP || "?"}:${c.SSH_PORT || 22}`, false],
    ["suricata", s.suricata_running ? "running" : "stopped", !s.suricata_running],
    ["tools", s.missing_core.length ? `missing ${s.missing_core.join(", ")}` : "core set ready", !!s.missing_core.length],
  ];
  $("#status-grid").innerHTML = cells.map(([k, v, warn]) =>
    `<div class="cell"><div class="k">${esc(k)}</div><div class="v ${warn ? "c31" : ""}" style="color:${warn ? "var(--yellow)" : "inherit"}">${esc(String(v))}</div></div>`).join("");

  const miss = $("#missing-tools");
  if (s.missing_core.length) {
    miss.classList.remove("hidden");
    miss.innerHTML = `missing core tools: <code>${s.missing_core.join("</code> <code>")}</code> — install them (apt install …) before running the affected modules`;
  } else miss.classList.add("hidden");
}

const KIND_LABEL = { info: "safe", attack: "attack", purple: "purple", report: "report", ids: "ids" };
let lastBusy = null;
function renderModules() {
  const busy = !!(STATE && STATE.job && STATE.job.status === "running");
  // Re-render only when the busy state flips — otherwise we'd wipe the user's
  // parameter inputs every 5 seconds.
  if (busy === lastBusy && $("#modules").children.length) { bindCards(); return; }
  lastBusy = busy;
  const phases = [...new Set(MODULES.map(m => m.phase))];
  $("#modules").innerHTML = phases.map(ph => `
    <div class="phase"><h2>${esc(ph)}</h2><div class="rule"></div></div>
    <div class="cards">${MODULES.filter(m => m.phase === ph).map(m => cardHtml(m, busy)).join("")}</div>`).join("");
  bindCards();
}

function cardHtml(m, busy) {
  const params = (m.params || []).map(p => {
    if (p.type === "toggle")
      return `<div class="param"><label title="${esc(p.key)}">${esc(p.label)}</label>
        <input type="checkbox" data-key="${esc(p.key)}" ${p.default == "1" ? "checked" : ""}></div>`;
    if (p.type === "select")
      return `<div class="param"><label>${esc(p.label)}</label><select data-key="${esc(p.key)}">
        ${p.options.map(o => `<option ${o === p.default ? "selected" : ""}>${esc(o)}</option>`).join("")}</select></div>`;
    return `<div class="param"><label>${esc(p.label)}</label>
      <input type="${p.type === "number" ? "number" : "text"}" data-key="${esc(p.key)}" value="${esc(p.default)}" placeholder="${esc(p.key)}"></div>`;
  }).join("");
  const pill = `<span class="chip ${m.kind === "attack" ? "bad" : m.kind === "purple" ? "purple" : ""}">${KIND_LABEL[m.kind] || m.kind}</span>`;
  return `<div class="card kind-${m.kind}" data-id="${esc(m.id)}">
    <div class="card-head"><h4>${esc(m.name)}</h4>${pill}</div>
    <p>${esc(m.desc)}</p>
    ${m.expects ? `<div class="expects">detects: ${esc(m.expects)}</div>` : ""}
    ${params ? `<div class="params">${params}</div>` : ""}
    <div class="cli">${esc(m.cli)}</div>
    <div class="card-foot">
      <span class="hint">${m.kind === "attack" ? "typed YES gate" : "no gate"}</span>
      <button class="btn ${m.kind === "attack" ? "danger" : "primary"}" data-run="${esc(m.id)}"
        ${busy ? "disabled" : ""}>${busy ? "busy" : "Run"}</button>
    </div></div>`;
}

function collectParams(card) {
  const params = {};
  card.querySelectorAll("[data-key]").forEach(inp => {
    params[inp.dataset.key] = inp.type === "checkbox" ? (inp.checked ? "1" : "0") : inp.value;
  });
  return params;
}

function bindCards() {
  $$("[data-run]").forEach(btn => btn.onclick = () => runModule(btn.dataset.run));
}

/* ---------- run flow (with the typed-YES gate) ---------- */
let pendingRun = null;
function runModule(id) {
  const m = MODULES.find(x => x.id === id);
  if (!m) return;
  const card = document.querySelector(`.card[data-id="${id}"]`);
  const params = card ? collectParams(card) : {};
  if (m.kind === "attack") openModal(m, params);
  else fire(m, params, "");
}
function openModal(m, params) {
  pendingRun = { m, params };
  $("#modal-body").innerHTML = `
    <div class="box">
      <div class="lbl">action</div><div>${esc(m.gate)}</div>
      <div class="lbl" style="margin-top:8px">target</div><div class="mono">${esc(STATE.config.TARGET_IP || "unset")}</div>
      ${m.expects ? `<div class="lbl" style="margin-top:8px">expected detection</div><div>${esc(m.expects)}</div>` : ""}
    </div>
    <p class="hint">Same gate as the terminal, new surface: the script still re-checks
    LAB_NET, RFC1918 and scope.txt before sending a single packet.</p>`;
  $("#modal-input").value = "";
  $("#modal").classList.remove("hidden");
  $("#modal-input").focus();
}
function closeModal() { $("#modal").classList.add("hidden"); pendingRun = null; }
$("#modal-cancel").onclick = closeModal;
$("#modal-input").addEventListener("keydown", e => {
  if (e.key === "Enter") tryConfirm();
  if (e.key === "Escape") closeModal();
});
$("#modal-go").onclick = tryConfirm;
function tryConfirm() {
  if (!pendingRun) return;
  const v = $("#modal-input").value.trim();
  if (v !== "YES") { toast("type exactly: YES", "err"); return; }
  const { m, params } = pendingRun;
  closeModal();
  fire(m, params, "YES");
}
async function fire(m, params, confirm) {
  try {
    const res = await api("/api/run", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ module: m.id, params, confirm }),
    });
    showTab("terminal");
    attachStream(res.job.id);
    refreshState();
  } catch (e) { toast(e.message, "err"); }
}

/* ---------- terminal + SSE ---------- */
const term = $("#term");
let counters = { ok: 0, warn: 0, err: 0, lines: 0 };
function resetTerm(label) {
  counters = { ok: 0, warn: 0, err: 0, lines: 0 };
  term.innerHTML = "";
  $("#c-ok").textContent = "0"; $("#c-warn").textContent = "0"; $("#c-err").textContent = "0";
  $("#c-lines").textContent = "0 lines";
  $("#job-label").textContent = label || "job";
  $("#job-exit").textContent = "";
  $("#job-dur").textContent = "";
}
function termLine(raw) {
  const div = document.createElement("div");
  div.innerHTML = ansiToHtml(raw);
  term.appendChild(div);
  counters.lines++;
  const t = div.textContent || "";
  if (t.includes("[+]")) counters.ok++;
  if (t.includes("[!]")) counters.warn++;
  if (t.includes("[x]")) counters.err++;
  $("#c-ok").textContent = counters.ok;
  $("#c-warn").textContent = counters.warn;
  $("#c-err").textContent = counters.err;
  $("#c-lines").textContent = `${counters.lines} lines`;
  if ($("#autoscroll").checked) term.scrollTop = term.scrollHeight;
}
function attachStream(jobId) {
  if (ES) ES.close();
  resetTerm($("#job-label").textContent);
  ES = new EventSource("/api/stream");
  ES.addEventListener("meta", e => {
    const j = JSON.parse(e.data);
    $("#job-label").textContent = j.label;
    $("#job-status").textContent = j.status;
    $("#job-status").className = "chip " + (j.status === "running" ? "run" : j.status === "done" ? "ok" : "bad");
    startTicker(j);
  });
  ES.addEventListener("line", e => { termLine(JSON.parse(e.data)); });
  ES.addEventListener("exit", e => {
    const j = JSON.parse(e.data);
    $("#job-status").textContent = j.status;
    $("#job-status").className = "chip " + (j.status === "done" ? "ok" : j.status === "aborted" ? "warn" : "bad");
    $("#job-exit").textContent = `exit=${j.exit}`;
    stopTicker();
    toast(`job ${j.status} (exit ${j.exit}) — log: ${j.log.split("/").pop()}`, j.status === "done" ? "ok" : "err");
    ES.close(); ES = null;
    refreshState();
  });
  ES.addEventListener("idle", () => {
    $("#job-status").textContent = "idle";
    ES.close(); ES = null;
  });
  ES.onerror = () => { if (ES) { ES.close(); ES = null; } };
}
let ticker = null;
function startTicker(j) {
  stopTicker();
  const t0 = j.started || Date.now() / 1000;
  ticker = setInterval(() => { $("#job-dur").textContent = fmtDur(Date.now() / 1000 - t0); }, 1000);
}
function stopTicker() { if (ticker) clearInterval(ticker); ticker = null; }

$("#btn-stop").onclick = async () => {
  try { await api("/api/stop", { method: "POST", body: "{}" }); toast("stopping job…"); }
  catch (e) { toast(e.message, "err"); }
};
$("#btn-clear").onclick = () => { term.innerHTML = ""; counters = { ok: 0, warn: 0, err: 0, lines: 0 }; $("#c-lines").textContent = "0 lines"; };

/* ---------- detection tab ---------- */
async function refreshDetect() {
  let d;
  try { d = await api("/api/detect"); } catch (e) { return; }
  $("#ids-status").innerHTML = `
    <div class="cell"><div class="k">suricata</div>
      <div class="v" style="color:${d.running ? "var(--green)" : "var(--yellow)"}">${d.running ? "running" : "stopped"}</div></div>
    <div class="cell"><div class="k">pids</div><div class="v">${esc(d.pids.join(", ") || "—")}</div></div>
    <div class="cell"><div class="k">fast.log</div><div class="v">${d.fastlog.exists ? (d.fastlog.readable ? `${d.fastlog.lines.length}+ lines` : "no permission") : "not created yet"}</div></div>
    <div class="cell"><div class="k">eve.json</div><div class="v">${d.eve.exists ? (d.eve.readable ? `${d.eve.alerts.length} signatures` : "no permission") : "not created yet"}</div></div>`;
  $("#det-perm-hint").textContent =
    (!d.fastlog.exists || !d.fastlog.readable || !d.eve.readable)
      ? "IDS logs unreadable — start the GUI with sudo (sudo make gui) or give the log files group read."
      : "";
  const fl = $("#fastlog");
  fl.innerHTML = d.fastlog.readable
    ? (d.fastlog.lines.map(l => ansiToHtml(l)).join("\n") || "(empty — no alerts yet)")
    : "…";
  $("#eve-table tbody").innerHTML = d.eve.readable
    ? d.eve.alerts.map(a => `<tr><td>${esc(a.sid)}</td><td>${a.count}</td><td>${esc(a.action)}</td><td>${esc(a.signature)}</td><td>${esc(a.last)}</td></tr>`).join("")
    : "";
}
$("#btn-det-refresh").onclick = refreshDetect;
$$("[data-run]").forEach(b => { if (b.dataset.run.startsWith("detect") || b.dataset.run === "suricata-install") b.onclick = () => runModule(b.dataset.run); });

/* ---------- config tab ---------- */
const CONF_GROUPS = [
  ["Network topology", ["LAB_IFACE", "ATTACKER_IP", "TARGET_IP", "GATEWAY_IP", "LAB_NET", "HOME_NET"]],
  ["Target services", ["SSH_PORT", "SSH_USER", "WORDLIST_SRC"]],
  ["Capture", ["CAPTURE_PORT", "PCAP_NAME", "SNAPLEN"]],
  ["Detection", ["SURICATA_CONF", "SURICATA_FASTLOG", "SURICATA_EVE", "SURICATA_LOCAL_RULES", "SURICATA_RULE_SRC"]],
  ["Scope / authorization", ["SCOPE_FILE", "ASSUME_YES", "ALLOW_NONLAB"]],
  ["Behaviour", ["WARMUP_SECS"]],
];
function renderConfig() {
  const c = STATE.config;
  $("#conf-form").innerHTML = CONF_GROUPS.map(([g, keys]) => `
    <div class="cfg-group">${esc(g)}</div>
    ${keys.map(k => `<div class="cfg-row"><label>${esc(k)}</label>
      <input data-conf="${esc(k)}" value="${esc(c[k] ?? "")}" autocomplete="off"></div>`).join("")}`).join("");
  $("#conf-form").querySelectorAll("input[data-conf]").forEach(inp =>
    inp.addEventListener("input", guardPreview));
  if (typeof (STATE.scope || {}).text === "string")
    $("#scope-text").value = STATE.scope.text;
  if (STATE.scope && STATE.scope.entries)
    $("#scope-chips").innerHTML = STATE.scope.entries.map(e => `<span class="chip run">${esc(e)}</span>`).join("");
  guardPreview();
}
async function guardPreview() {
  const get = k => $(`#conf-form input[data-conf="${k}"]`).value;
  const res = await fetch("/api/guard", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target: get("TARGET_IP"), net: get("LAB_NET"), allow_nonlab: get("ALLOW_NONLAB") }),
  }).then(r => r.json()).catch(() => null);
  const el = $("#guard-preview");
  if (!res) { el.textContent = ""; return; }
  el.className = "guard-preview " + (res.ok ? "ok" : "bad");
  el.textContent = res.reason;
}
$("#btn-save-conf").onclick = async () => {
  const values = {};
  $("#conf-form").querySelectorAll("input[data-conf]").forEach(i => values[i.dataset.conf] = i.value);
  try {
    const res = await api("/api/config", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ file: "lab.conf", values }),
    });
    if (res.ok) { toast("lab.conf saved — scripts re-read it on every run", "ok"); refreshState(); }
    else if (res.errors) {
      const el = $("#conf-errors");
      el.classList.remove("hidden");
      el.innerHTML = Object.entries(res.errors).map(([k, v]) => `${esc(k)}: ${esc(v)}`).join("<br>");
    }
  } catch (e) { toast(e.message, "err"); }
};
$("#btn-save-scope").onclick = async () => {
  try {
    await api("/api/config", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ file: "scope.txt", content: $("#scope-text").value }),
    });
    toast("scope.txt saved", "ok");
    refreshState();
  } catch (e) { toast(e.message, "err"); }
};

/* ---------- files tab ---------- */
const DIRS = ["logs", "captures", "analysis", "reports"];
function renderDirs() {
  $("#file-dirs").innerHTML = DIRS.map(d =>
    `<span class="chip dirchip ${d === currentDir ? "run" : ""}" data-dir="${d}">${d}/</span>`).join("");
  $$(".dirchip").forEach(ch => ch.onclick = () => listFiles(ch.dataset.dir, ""));
}
async function listFiles(dir, path) {
  currentDir = dir; currentPath = path;
  renderDirs();
  $("#files-crumb").textContent = `${dir}/${path ? path + "/" : ""}`;
  let data;
  try { data = await api(`/api/files?dir=${dir}&path=${encodeURIComponent(path)}`); }
  catch (e) { $("#files-table tbody").innerHTML = `<tr><td colspan="3">${esc(e.message)}</td></tr>`; return; }
  const rows = [];
  if (path) rows.push(`<tr data-name=".."><td colspan="3" class="mono">..</td></tr>`);
  $("#files-table tbody").innerHTML = rows.join("") + data.items.map(it =>
    `<tr data-name="${esc(it.name)}" data-rel="${esc(it.rel)}" data-dir="${it.dir ? "1" : ""}">
       <td>${it.dir ? "[dir]" : "[file]"} ${esc(it.name)}</td>
       <td>${it.dir ? "—" : fmtSize(it.size)}</td>
       <td>${fmtTime(it.mtime)}</td></tr>`).join("");
  $("#files-table tbody").querySelectorAll("tr").forEach(tr => {
    tr.onclick = () => {
      if (tr.dataset.name === "..") return listFiles(dir, path.split("/").slice(0, -1).join("/"));
      if (tr.dataset.dir === "1") return listFiles(dir, tr.dataset.rel);
      openFile(dir, tr.dataset.rel);
    };
  });
}
async function openFile(dir, rel) {
  try {
    const d = await api(`/api/file?path=${encodeURIComponent(dir + "/" + rel)}`);
    $("#file-title").textContent = `${dir}/${rel}` + (d.truncated ? " (truncated)" : "");
    $("#file-view").innerHTML = esc(d.content) || "(empty)";
    $("#btn-file-close").classList.remove("hidden");
  } catch (e) { toast(e.message, "err"); }
}
$("#btn-file-close").onclick = () => {
  $("#file-title").textContent = "pick a file";
  $("#file-view").textContent = "";
  $("#btn-file-close").classList.add("hidden");
};

/* ---------- state loop ---------- */
async function refreshState() {
  try {
    STATE = await api("/api/state");
    chipForGuard(STATE.guard);
    chipForJob(STATE.job);
    renderStatus();
    renderModules();
    if (!$("#conf-form").children.length) renderConfig();
    else if (typeof (STATE.scope || {}).text === "string"
             && document.activeElement !== $("#scope-text"))
      $("#scope-text").value = STATE.scope.text;
  } catch (e) {
    $("#chip-guard").className = "chip bad";
    $("#chip-guard").textContent = "server unreachable";
  }
}

/* ---------- boot ---------- */
(async function boot() {
  try { MODULES = (await api("/api/modules")).modules; } catch (e) { toast("cannot load modules", "err"); }
  await refreshState();
  setInterval(refreshState, 5000);
  if (STATE && STATE.job && STATE.job.status === "running") {
    showTab("terminal");
    resetTerm(STATE.job.label);
    $("#job-label").textContent = STATE.job.label;
    attachStream(STATE.job.id);
  }
})();
