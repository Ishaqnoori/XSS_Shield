/* XSS Shield — dashboard logic */
const API = location.protocol.startsWith("http") ? location.origin : "http://127.0.0.1:5000";
const OFFLINE = "The XSS Shield server isn't running. Start it with XSS_SHIELD.bat (option 1).";

/* ---------- helpers ---------- */
const $ = (s, el = document) => el.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, c =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const pctOf = (x, digits = 2) => x == null ? "–" : `${(x * 100).toFixed(digits)}%`;
const fmtDate = (d) => {
  const t = new Date(d);
  return isNaN(t) ? esc(d) : t.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
};
const empty = (cols, text) => `<tr><td colspan="${cols}" class="empty">${text}</td></tr>`;

/* Write HTML only when it changed: no flicker, no lost scroll or focus while a page refreshes itself.
   A container whose form control has focus is left alone until the user is done with it. */
function setHTML(el, html) {
  if (typeof el === "string") el = $(el);
  if (el.__html === html || (el.contains(document.activeElement) && document.activeElement.matches("select,input,textarea"))) return;
  el.__html = html;
  el.innerHTML = html;
}

/* ---------- API ---------- */
async function getJSON(path) {
  const r = await fetch(API + path);
  if (!r.ok) throw new Error(`request failed (${r.status})`);
  return r.json();
}
/* Send a change. Returns {ok, data} or {ok: false, error} with the server's own message. */
async function send(path, body, method = "POST") {
  try {
    const r = await fetch(API + path, { method, headers: { "Content-Type": "application/json" },
                                        body: body == null ? undefined : JSON.stringify(body) });
    const data = r.status === 204 ? {} : await r.json().catch(() => ({}));
    return r.ok ? { ok: true, data } : { ok: false, error: data.error || `Request failed (${r.status})` };
  } catch (_) { return { ok: false, error: OFFLINE }; }
}
/* Result of a form action: errors stay next to the form, success shows a short toast. */
function report(res, errEl, okText) {
  errEl.hidden = res.ok;
  if (res.ok) { if (okText) toast(okText); } else errEl.textContent = res.error;
  return res.ok;
}

function toast(text, kind = "ok") {
  const t = document.createElement("div");
  t.className = `toast ${kind}`; t.textContent = text;
  $("#toasts").append(t);
  setTimeout(() => { t.classList.add("out"); setTimeout(() => t.remove(), 300); }, 3500);
}

/* ---------- navigation and refresh ---------- */
const PAGES = {
  scanner:  { load: () => {} },
  overview: { load: loadOverview, every: 15000 },
  monitor:  { load: loadMonitor, every: 30000 },                    // every 3 s while a run is in progress
  watch:    { load: () => Promise.all([loadSources(), loadWatch()]), refresh: () => loadWatch(), every: 3000 },
  models:   { load: loadModels, refresh: loadLearning, every: 0 },    // polls only while the model is updating
  attacks:  { load: () => loadFeed(false) },
};
const ALIASES = { dashboard: "overview", about: "models", sites: "scanner" };   // older links keep working
let current = null, timer = null;

function showPage(name) {
  name = ALIASES[name] || name;
  if (!PAGES[name]) name = "scanner";
  current = name;
  Object.keys(PAGES).forEach(p => { $("#page-" + p).hidden = p !== name; });
  document.querySelectorAll(".nav a").forEach(a => a.dataset.page === name ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  window.scrollTo(0, 0);
  Promise.resolve(PAGES[name].load()).catch(() => {}).finally(schedule);
}
/* One timer for the visible page only; nothing is polled while the browser tab is hidden. */
function schedule() {
  clearTimeout(timer);
  const p = PAGES[current];
  if (!p.every || document.hidden) return;
  const page = current;
  timer = setTimeout(async () => {
    if (page !== current) return;
    await Promise.resolve((p.refresh || p.load)()).catch(() => {});
    schedule();
  }, p.every);
}
window.addEventListener("hashchange", () => showPage(location.hash.slice(1)));
document.addEventListener("visibilitychange", () => {
  if (document.hidden) { clearTimeout(timer); return; }
  const p = PAGES[current];
  if (p.every) Promise.resolve((p.refresh || p.load)()).catch(() => {}).finally(schedule);
  checkServer();
});

/* Connection pill in the top bar */
async function checkServer() {
  const pill = $("#api-status");
  try {
    const h = await getJSON("/health");
    pill.className = "api-status " + (h.model_loaded ? "ok" : "warn");
    pill.textContent = h.model_loaded ? "Model ready" : "Model not loaded";
  } catch (_) { pill.className = "api-status down"; pill.textContent = "Server offline"; }
}

/* ---------- scanner ---------- */
class ServerError extends Error {}          // server answered with a problem (shown to the user)

async function serverScan(url) {
  let r;
  try {
    r = await fetch(`${API}/scan`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }) });
  } catch (_) { throw new ServerError(OFFLINE); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new ServerError(data.error || `Server error ${r.status}`);
  return {
    findings: data.findings.filter(f => f.label === "malicious").map(f => ({
      where: f.location, text: f.segment, type: f.xss_type, decoded: f.decoded, confidence: f.confidence, inPage: f.in_page })),
    uncertain: data.findings.filter(f => f.label === "uncertain").length,
    risk: data.risk, passive: data.passive, notSent: data.not_sent || [], pageError: data.page_error, ms: data.timings_ms
  };
}
async function animateSteps(done) {
  const steps = [...document.querySelectorAll("#progress li")];
  steps.forEach(li => li.className = "");
  for (let i = 0; i < steps.length; i++) {
    steps[i].className = "running";
    await (i === steps.length - 1 ? done : Promise.race([done, sleep(300)]));   // never slower than the real scan
    steps[i].className = "done";
  }
}
async function runScan(url) {
  const err = $("#form-error");
  err.hidden = true;
  let parsed;
  try { parsed = new URL(url); } catch (_) {}
  if (!parsed || !/^https?:$/.test(parsed.protocol)) {
    err.textContent = "Enter a full website address starting with http:// or https://";
    err.hidden = false; return;
  }
  const btn = $("#scan-btn");
  btn.disabled = true; btn.textContent = "Checking…";
  $("#report").hidden = true;
  $("#progress").hidden = false;
  let result, problem;
  const work = serverScan(url).then(r => { result = r; }).catch(e => { problem = e.message; });
  await animateSteps(work);
  if (problem) { $("#progress").hidden = true; err.textContent = problem; err.hidden = false; }
  else renderReport(url, result);
  btn.disabled = false; btn.textContent = "Check website";
}

function renderReport(url, r) {
  const attack = r.findings.length > 0;
  const { score, level } = r.risk;
  const cls = !attack ? "is-safe" : score >= 55 ? "is-attack" : "is-warn";
  const conf = r.findings.map(x => x.confidence).filter(c => c != null);
  const confText = conf.length ? `Model confidence ${(Math.max(...conf) * 100).toFixed(1)}%.` : "";
  const note = [r.pageError ? `The page could not be opened (${r.pageError}), so only the link itself was judged by the trained model; nothing was sent.`
                  : "Checked by the trained model from one normal visit to the page; no attack or test input was sent.",
                r.notSent.length ? `The link's ${r.notSent.map(n => `"${n}"`).join(", ")} parameter${r.notSent.length > 1 ? "s were" : " was"} judged from the address and left out of the visit, because it contains code.` : "",
                r.uncertain ? `${r.uncertain} more part(s) looked suspicious but the model was not confident.` : ""].filter(Boolean).join(" ");
  const total = r.ms ? Object.values(r.ms).reduce((a, b) => a + b, 0) : null;
  const runs = x => x.inPage === true ? "Yes" : x.inPage === false ? "No, shown as text"
    : r.pageError ? "Not known: page not opened" : x.type === "DOM-based" ? "Only if a page script uses the # part" : "Not sent to the site";
  const rows = r.findings.map(x => `
    <tr>
      <td class="nowrap">${esc(x.where)}</td>
      <td><span class="code">${esc(x.text.slice(0, 220))}</span>${x.decoded ? `<span class="code decoded">Decoded: ${esc(x.decoded.slice(0, 220))}</span>` : ""}</td>
      <td class="nowrap">${esc(x.type)}</td>
      <td class="nowrap">${runs(x)}</td>
    </tr>`).join("");
  const { reasons, advice } = r.risk;
  $("#report").innerHTML = `
    <div class="verdict ${cls}">
      <div class="verdict-top">
        <h2>${attack ? "XSS attack found" : "No XSS attack found"}<span class="level ${level.toLowerCase()}">${level}</span></h2>
        <div class="score">Risk <b>${score}</b> / 100</div>
      </div>
      <p>${!attack ? `Nothing in the link or on the page looked like an XSS attack. ${confText}`
        : r.findings.every(x => x.where.startsWith("URL")) ? `The link carries XSS attack code (${r.findings.length} part${r.findings.length > 1 ? "s" : ""}). ${confText}`
        : `${r.findings.length} part${r.findings.length > 1 ? "s" : ""} of this link or page can run code in a visitor's browser. ${confText}`}</p>
      <div class="meter"><i style="width:${score}%"></i></div>
      <p class="note">${esc(note)}${total != null ? ` Checked in ${(total / 1000).toFixed(1)} s.` : ""}</p>
    </div>
    ${attack ? `
    <section class="findings">
      <h3>Where it was found</h3>
      <div class="table-scroll"><table class="data">
        <thead><tr><th scope="col">Location</th><th scope="col">Code</th><th scope="col">XSS type</th><th scope="col">Runs on page</th></tr></thead>
        <tbody>${rows}</tbody>
      </table></div>
    </section>
    <div class="two-col">
      <section><h3>Why it was flagged</h3><ul class="plain-list">${reasons.map(t => `<li>${esc(t)}</li>`).join("")}</ul></section>
      <section><h3>What you should do</h3><ul class="plain-list">${advice.map(t => `<li>${esc(t)}</li>`).join("")}</ul></section>
    </div>` : ""}
    ${r.passive ? passiveHtml(r.passive) : ""}`;
  $("#report").hidden = false;
  $("#progress").hidden = true;
  $("#report").scrollIntoView({ behavior: "smooth", block: "start" });
}
function passiveHtml(p) {
  const rows = p.checks.map(c => `<tr><td class="nowrap">${esc(c.name)}</td>
    <td class="nowrap ${c.status === "PASS" ? "pass" : c.status === "FAIL" ? "fail" : ""}">${c.status === "PASS" ? "Pass" : c.status === "FAIL" ? "Fail" : "Not applicable"}</td>
    <td class="nowrap">${c.points}/${c.max}</td><td>${esc(c.detail)}</td></tr>`).join("");
  const risky = p.risky_scripts.map(s => `<li>Script #${s.script} reads <code>${esc(s.source)}</code> and writes it to <code>${esc(s.sink)}</code></li>`).join("");
  return `<section class="passive"><h3>Security posture <span class="grade ${p.grade}">${p.grade}</span> ${p.score}/100</h3>
    <p class="note">From a normal visit only (no attack sent). This grades the site's protection; a missing control is a weakness, not an XSS finding.${p.capped ? " Grade capped at C: risky script and no CSP." : ""}</p>
    <div class="table-scroll"><table class="data"><thead><tr><th scope="col">Check</th><th scope="col">Result</th><th scope="col">Points</th><th scope="col">Detail</th></tr></thead>
    <tbody>${rows}</tbody></table></div>
    ${risky ? `<h3>Risky scripts</h3><ul class="plain-list">${risky}</ul>` : ""}
    ${p.notes.map(n => `<p class="note">${esc(n)}</p>`).join("")}</section>`;
}
/* ---------- overview ---------- */
const card = (href, label, value, sub, tone = "") => {
  const body = `<span class="card-label">${label}</span><strong class="card-value">${value}</strong><span class="card-sub">${sub}</span>`;
  return href ? `<a class="card ${tone}" href="${href}">${body}</a>` : `<div class="card ${tone}">${body}</div>`;
};

async function loadOverview() {
  const safe = p => getJSON(p).catch(() => null);
  const [metrics, scans, mine, mon, open, learning] = await Promise.all([
    safe("/api/models/metrics"), safe("/api/scans"), safe("/api/sites?monitored=1"), safe("/api/monitor?compact=1"),
    safe("/api/watch/incidents?status=Open"), safe("/api/learning")]);
  if (!scans) {
    setHTML("#ov-cards", `<p class="note">${OFFLINE}</p>`);
  } else {
    const grades = (mon ? mon.results : []).filter(r => (mine || []).some(s => s.url === r.site) && r.grade).map(r => r.grade);
    const worst = grades.sort().pop();
    const v = metrics && metrics.validation;
    setHTML("#ov-cards", [
      card("#models", "Model in use", esc(metrics ? metrics.deployed : "–"),
           v ? `${pctOf(v.accuracy, 1)} on the independent validation set` : "Results unavailable", "text"),
      card("#monitor", "Your websites", (mine || []).length,
           worst ? `Weakest grade: <span class="grade ${worst}">${worst}</span>` : "Add your websites in Passive monitor", worst && "DF".includes(worst) ? "bad" : ""),
      card("#watch", "Open incidents", (open || []).length,
           (open || []).length ? "Visitors scouting or attacking your sites" : "No open incidents", (open || []).length ? "bad" : ""),
      card("#models", "Self-learning", learning && learning.running ? "Updating…" : (learning ? learning.history.length : 0),
           learning && learning.running ? "A new model is being validated" : learning && learning.last
             ? `Last update: ${learning.last.kept ? "new model promoted" : "old model kept"}` : "Teach the model on the Models tab", "text"),
    ].join(""));
  }
  const log = (scans || []).map(x => ({ t: x.time, url: x.url, attack: x.attack, level: x.level, score: x.score }));
  $("#st-total").textContent = log.length;
  $("#st-attacks").textContent = log.filter(x => x.attack).length;
  $("#st-critical").textContent = log.filter(x => x.level === "Critical").length;
  $("#st-clean").textContent = log.filter(x => !x.attack).length;
  setHTML("#log-body", log.length ? log.slice(0, 200).map(x => `
    <tr>
      <td class="nowrap">${esc(new Date(x.t).toLocaleString())}</td>
      <td><span class="code">${esc(x.url.slice(0, 90))}</span></td>
      <td class="nowrap ${x.attack ? "res-attack" : "res-safe"}">${x.attack ? "XSS attack" : "Clean"}</td>
      <td class="nowrap"><span class="level ${esc(x.level).toLowerCase()}">${esc(x.level)}</span> ${x.score}</td>
    </tr>`).join("") : empty(4, "No websites checked yet. Use the Scanner to check one."));
}

/* ---------- passive monitor ---------- */
let mySites = [], monShowAll = false;
const MON_SHOWN = 100;
const GRADE_ORDER = "FDCBA";
const NEXT_STATUS = { Reported: ["Acknowledged", "Mark acknowledged"], Acknowledged: ["Fixed", "Mark fixed"] };
async function loadMonitor() {
  let m, d, mine;
  try {
    [m, d, mine] = await Promise.all([getJSON("/api/monitor?compact=1"), getJSON("/api/disclosures"), getJSON("/api/sites?monitored=1")]);
  } catch (_) { $("#mon-status").textContent = OFFLINE; return; }
  mySites = mine;
  PAGES.monitor.every = m.status.running ? 3000 : 30000;
  const tr = await getJSON("/api/monitor/tranco").catch(() => null);
  const trText = !tr ? "" : tr.state === "downloading" ? " Downloading the Tranco list…"
    : tr.state === "error" ? ` Tranco download failed: ${tr.error}`
    : tr.present ? ` Tranco list: ${tr.domains.toLocaleString()} domains (${tr.indian.toLocaleString()} Indian).` : " Tranco list not downloaded yet.";
  $("#mon-status").textContent = (m.status.running ? `A run is in progress: ${m.status.done} of ${m.status.sites} sites checked…`
    : m.run_at ? `Last run ${new Date(m.run_at).toLocaleString()}: ${m.scanned}/${m.sites} sites checked in ${m.seconds} s. Site list: ${m.site_list_size} sites.`
    : `No run yet. Site list: ${m.site_list_size} sites.`) + trText;
  setHTML("#mon-mine", mine.map(s => `<li class="row-item"><code>${esc(s.url)}</code>
      <button type="button" class="link-btn" data-action="unmonitor" data-id="${s.id}">Remove</button></li>`).join("")
    || `<li class="empty">No websites added yet.</li>`);
  // your websites first, then the weakest grades, sites that could not be checked last
  const mineSet = new Set(mine.map(s => s.url));
  const rank = r => [mineSet.has(r.site) ? 0 : 1, r.error ? 6 : GRADE_ORDER.indexOf(r.grade)];
  const results = (m.results || []).slice().sort((a, b) => { const x = rank(a), y = rank(b); return x[0] - y[0] || x[1] - y[1]; });
  const shown = monShowAll ? results : results.slice(0, MON_SHOWN);
  setHTML("#mon-body", shown.map(r => r.error
    ? `<tr><td>${esc(r.site)}</td><td>–</td><td colspan="3" class="muted">${r.pending ? "Checking now…" : `Could not scan: ${esc(r.error)}`}</td></tr>`
    : `<tr><td>${esc(r.site)}${mineSet.has(r.site) ? ' <span class="pill ok">yours</span>' : ""}</td><td class="nowrap"><span class="grade ${r.grade}">${r.grade}</span> ${r.score}</td>
        <td>${esc(r.failed.join(", ") || "none")}</td><td>${r.risky}</td><td>${esc((r.changes || []).join("; ") || "–")}</td></tr>`).join("")
    || empty(5, "No run yet. Add a website above, or run on the full site list."));
  const more = $("#mon-more");
  more.hidden = results.length <= MON_SHOWN;
  more.textContent = monShowAll ? `Show the first ${MON_SHOWN}` : `Show all ${results.length.toLocaleString()} websites`;
  setHTML("#disc-body", d.map(x => {
    const next = NEXT_STATUS[x.status];
    const act = x.status === "Found" ? `<button type="button" class="btn small" data-action="approve" data-id="${x.id}">Approve</button>`
      : next ? `<button type="button" class="btn small ghost" data-action="disclosure-status" data-id="${x.id}" data-status="${next[0]}">${next[1]}</button>` : "";
    return `<tr><td>${esc(x.url)}</td><td>${x.issues.map(i => `<div><strong>${i.category === "possible_xss" ? "Possible XSS" : "Advisory"}:</strong> ${esc(i.title.replace("Configuration advisory: ", ""))}</div>`).join("") || "–"}</td>
      <td>${esc(x.contact)}<br><small class="muted">${esc(x.via)}</small></td><td><span class="pill ${esc(x.status)}">${esc(x.status)}</span></td><td>${act}</td></tr>`;
  }).join("") || empty(5, "No reports yet."));
}
async function runMonitor(urls) {
  const res = await send("/api/monitor/run", { urls });
  toast(res.ok ? "Monitoring run started" : res.error, res.ok ? "ok" : "err");
  setTimeout(loadMonitor, 800);
}

/* ---------- attacker watch ---------- */
async function loadSources() {
  const rows = await getJSON("/api/watch/sources").catch(() => null);
  if (!rows) return;
  setHTML("#src-body", rows.map(s => `<tr><td>${esc(s.site)}</td><td><code>${esc(s.log_path)}</code></td>
      <td class="nowrap">${fmtDate(s.created_at)}</td>
      <td><button type="button" class="link-btn" data-action="unfollow" data-id="${s.id}">Stop following</button></td></tr>`).join("")
    || empty(4, "No log files registered yet."));
}
const UPLOAD_CHUNK = 50000;          // lines per request (the server's limit)
async function uploadLog(e) {
  e.preventDefault();
  const site = $("#upload-site").value.trim(), file = $("#upload-file").files[0], err = $("#src-error");
  if (!file) return;
  const lines = (await file.text()).split(/\r?\n/).filter(Boolean);
  let parsed = 0;
  for (let i = 0; i < lines.length; i += UPLOAD_CHUNK) {
    const res = await send("/api/watch/ingest", { site, lines: lines.slice(i, i + UPLOAD_CHUNK) });
    if (!report(res, err)) return;
    parsed += res.data.parsed;
  }
  $("#upload-form").reset();
  toast(`${parsed.toLocaleString()} new log line(s) read from ${file.name}`);
  selectWatchSite(new URL(site).origin + "/");
}
function selectWatchSite(site) {
  const sel = $("#watch-site");
  if (![...sel.options].some(o => o.value === site)) sel.add(new Option(site, site));
  sel.value = site; loadWatch();
}
const INCIDENT_STATUSES = ["Open", "Investigating", "Closed"];
async function loadWatch() {
  const sel = $("#watch-site");
  let w;
  try { w = await getJSON(`/api/watch${sel.value ? `?site=${encodeURIComponent(sel.value)}` : ""}`); }
  catch (_) { $("#watch-status").textContent = OFFLINE; return; }
  if (w.sites.join("|") !== [...sel.options].map(o => o.value).join("|")) {
    sel.innerHTML = w.sites.map(s => `<option value="${esc(s)}">${esc(s)}</option>`).join("");
    sel.value = w.site || "";
  }
  sel.hidden = !w.sites.length;
  $("#watch-status").textContent = !w.site ? "No site yet: register an access log or upload one below."
    : `Reading ${w.logs.length ? w.logs.join(", ") : "uploaded logs"} · ${w.visitors.length} visitor(s) · ${w.alerts.length} alert(s) · behaviour model ${w.behaviour_model ? "on" : "not trained"} · live`;
  setHTML("#watch-visitors", w.visitors.map(v => `<tr><td>${esc(v.visitor)}<br><small class="muted">${esc(v.user_agent.slice(0, 50))}</small></td>
      <td><span class="stage ${v.stage}">${v.stage}</span>${v.anomaly && v.anomaly.anomalous ? '<br><small class="fail">unusual behaviour</small>' : ""}</td>
      <td>${esc(v.likely_target || "–")}</td>
      <td>${esc(v.evidence.slice(-3).join("; ") || "–")}${v.anomaly ? `<br><small class="muted">behaviour score ${v.anomaly.score}</small>` : ""}</td></tr>`).join("")
    || empty(4, "No visitors yet."));
  setHTML("#watch-incidents", (w.incidents || []).map(i => `<tr><td>${esc(i.visitor)}</td><td>${esc(i.incident_type.replace("_", " "))}</td>
      <td><span class="sev ${esc(i.severity).toUpperCase()}">${esc(i.severity)}</span></td><td>${i.risk_score}</td>
      <td><select class="mini" data-change="incident-status" data-id="${i.id}" aria-label="Incident status">${INCIDENT_STATUSES.map(s =>
        `<option${s === i.status ? " selected" : ""}>${s}</option>`).join("")}</select></td><td>${esc(i.summary || "")}</td></tr>`).join("")
    || empty(6, "No incidents yet."));
  setHTML("#watch-alerts", w.alerts.slice().reverse().map(a => `<li><strong>${esc(a.stage)}</strong> · ${esc(a.visitor)}
      ${a.target ? `· target ${esc(a.target)}` : ""}<br>${esc(a.why)} <small class="muted">${new Date(a.time * 1000).toLocaleTimeString()}</small></li>`).join("")
    || `<li class="empty">No alerts yet.</li>`);
}

/* ---------- models ---------- */
async function loadModels() {
  const m = await getJSON("/api/models/metrics").catch(() => null);
  if (!m) { setHTML("#md-cards", `<p class="note">${OFFLINE}</p>`); return loadLearning(); }
  const best = (m.comparison || []).find(r => r.model === m.deployed) || {};
  const v = m.validation || {};
  const beh = ((m.behaviour || {}).evaluation || []);
  const attackers = beh.filter(r => r.traffic.startsWith("attacker"));
  const normal = beh.find(r => r.traffic.startsWith("normal"));
  setHTML("#md-cards", [
    card(null, "Deployed model", esc(m.deployed), `${m.features} features · trained ${m.trained_at ? fmtDate(m.trained_at) : "–"}`, "text"),
    card(null, "Test accuracy", pctOf(best.accuracy), `${best.false_alarms ?? "–"} false alarms · ${best.missed ?? "–"} attacks missed`),
    card(null, "Independent validation", pctOf(v.accuracy, 1),
         `attacks caught ${pctOf(v.attacks_caught, 0)} · normal passed ${pctOf(v.normal_passed, 1)} · ${v.samples ?? 0} samples`),
    card(null, "Attacker Watch model", attackers.length ? pctOf(Math.min(...attackers.map(r => r.rate)), 1) : "–",
         `weakest attacker type caught · ${normal ? pctOf(normal.rate, 1) : "–"} of normal visitors flagged`),
  ].join(""));
  const n = m.dataset && m.dataset.test;
  $("#md-compare-note").textContent = `Every model trained on the same data and tested on the same ${n ? n.toLocaleString() + " " : ""}held-out samples (near-copies never cross the split). Precision: how many flagged items really were attacks. Recall: how many attacks were caught.`;
  setHTML("#md-compare", (m.comparison || []).map(r => `<tr${r.model === m.deployed ? ' class="hl"' : ""}><td>${esc(r.model)}${r.model === m.deployed ? ' <span class="pill ok">in use</span>' : ""}</td>
      <td>${pctOf(r.accuracy)}</td><td>${pctOf(r.precision)}</td><td>${pctOf(r.recall)}</td><td>${pctOf(r.f1)}</td><td>${r.false_alarms}</td><td>${r.missed}</td></tr>`).join("")
    || empty(7, "No results yet: retrain the models (XSS_SHIELD.bat, option 5)."));
  const fam = m.unseen_families || [];
  setHTML("#md-robust", (m.robustness || []).map(r => `<tr><td>${esc(r.test)}</td><td>${pctOf(r.accuracy)}</td><td>${r.samples ? r.samples.toLocaleString() : "full test set"}</td></tr>`).join("")
    + (fam.length ? `<tr><td>Event handlers never seen in training</td><td>${fam.filter(f => f.recall >= 1).length} of ${fam.length} families at 100%</td><td>${fam.reduce((a, f) => a + f.attacks, 0).toLocaleString()}</td></tr>` : "")
    || empty(3, "No results yet."));
  setHTML("#md-behaviour", beh.map(r => `<tr><td>${esc(r.traffic.replace("attacker: ", "Attacker: ").replace(/_/g, " "))}</td>
      <td class="${r.traffic.startsWith("normal") ? "" : r.rate >= 0.9 ? "pass" : "fail"}">${pctOf(r.rate, 1)} <small class="muted">(${r.flagged}/${r.sessions})</small></td>
      <td>${r.median_requests_to_flag ?? "–"}</td></tr>`).join("") || empty(3, "Behaviour model not trained."));
  const rs = m.real_sites, rp = rs && rs.real_pages, ln = rs && rs.links;
  $("#md-real-note").textContent = rs ? `Measured ${new Date(rs.time).toLocaleString()} on the model trained ${fmtDate(rs.model_trained)}. Pages: one normal visit per site, nothing else sent. Links: judged from the address only, never opened.`
    : "Not measured yet: run XSS_SHIELD.bat, option 6 (or cd models && python real_site_eval.py).";
  setHTML("#md-real", rs ? [
      ["Real websites judged clean", pctOf(rp.clean_rate, 1), `${rp.clean} of ${rp.reached} opened (${rp.could_not_open} could not be opened)`],
      ["Pieces of real website code flagged", pctOf(rp.segment_false_alarm_rate, 2), `${rp.segments_flagged} of ${rp.segments_checked.toLocaleString()}`],
      ["Attack links detected", pctOf(ln.attack_links.rate, 1), `${ln.attack_links.flagged} of ${ln.attack_links.links}`],
      ["Ordinary search links flagged", pctOf(ln.normal_links.rate, 1), `${ln.normal_links.flagged} of ${ln.normal_links.links}`],
    ].map(([a, b, c]) => `<tr><td>${a}</td><td>${b}</td><td>${c}</td></tr>`).join("") : empty(3, "No measurement yet."));
  const ds = m.dataset;
  setHTML("#md-dataset", ds ? Object.entries(ds.by_source).map(([s, c]) => `<tr><td>${esc(s.replace(/_/g, " "))}</td><td>${c.attacks.toLocaleString()}</td><td>${c.safe.toLocaleString()}</td></tr>`).join("")
    + `<tr class="total"><td>Total · ${ds.train.toLocaleString()} train / ${ds.test.toLocaleString()} test</td><td>${ds.attacks.toLocaleString()}</td><td>${ds.safe.toLocaleString()}</td></tr>` : empty(3, "Dataset not found."));
  return loadLearning();
}
async function loadLearning() {
  const safe = p => getJSON(p).catch(() => null);
  const [st, conflicts] = await Promise.all([safe("/api/learning"), safe("/api/learning/conflicts")]);
  const last = st && st.last;
  const base = "Teach the model an example it got wrong. A new model is only promoted if it still reaches 90% on attacks AND on normal code in the independent validation set; otherwise the old one is kept.";
  $("#learn-status").textContent = st && st.running ? "Updating the model and validating it…"
    : last ? `${base} Last update ${new Date(last.time).toLocaleString()}: ${last.kept ? "new model promoted" : "old model kept"}${last.note ? ` (${last.note})` : ""}.` : base;
  PAGES.models.every = st && st.running ? 3000 : 0;      // follow an update until it is decided
  setHTML("#learn-conflicts", (conflicts || []).map(c => `<tr><td><span class="code">${esc(c.records[0].text.slice(0, 160))}</span></td>
      <td>${[...new Set(c.records.map(r => r.label ? "Attack" : "Safe"))].join(" and ")} · ${c.records.length} record(s)</td>
      <td class="nowrap"><button type="button" class="btn small" data-action="resolve" data-fp="${esc(c.fingerprint)}" data-label="1">Attack</button>
          <button type="button" class="btn small ghost" data-action="resolve" data-fp="${esc(c.fingerprint)}" data-label="0">Safe</button></td></tr>`).join("")
    || empty(3, "No conflicts."));
  $("#learn-conflicts-box").hidden = !(conflicts || []).length;
}

/* ---------- live threat feed ---------- */
// Everything here comes from the backend (/api/xss-feed), which pulls CISA KEV,
// NIST NVD and FIRST EPSS once a day. The browser only shows it; nothing is made up.
let feed = null, kevShowAll = false;
const KEV_SHOWN = 10;
const daysAgo = d => (Date.now() - new Date(d)) / 864e5;
const newBadge = (d, days) => daysAgo(d) <= days ? '<span class="badge-new">New</span>' : "";
const pct = p => p == null ? '<span class="muted">Not scored</span>' : p >= 0.1 ? `${(p * 100).toFixed(0)}%` : `${(p * 100).toFixed(1)}%`;
const nvdLink = cve => `<a class="code" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}" target="_blank" rel="noopener">${esc(cve)}</a>`;

async function loadFeed(force) {
  if (feed && !force) return;
  const status = $("#feed-updated");
  status.textContent = force ? "Downloading the latest data (this can take a minute)…" : "Loading the latest data…";
  feed = await getJSON(`/api/xss-feed${force ? "?refresh=1" : ""}`).catch(() => null);
  if (!feed || !feed.updated_at || !("watch" in feed || "kev" in feed)) {
    feed = null;
    status.textContent = "Live data couldn't be loaded. Start the backend and refresh.";
    ["#kev-body", "#watch-body"].forEach(id => setHTML(id, empty(5, "No data yet. This list only shows official records, so it stays empty until the backend can download them.")));
    return;
  }
  const when = new Date(feed.updated_at);
  const hrs = (Date.now() - when) / 36e5;
  status.textContent = `Updated ${when.toLocaleString()}. Next update in about ${Math.max(1, Math.round(24 - hrs))} hour${Math.round(24 - hrs) === 1 ? "" : "s"}.`;
  const stale = [];
  if (hrs > 36) stale.push(`This data is ${Math.round(hrs / 24)} day(s) old.`);
  if (feed.kev_from) stale.push(`The "Under attack" list is from ${new Date(feed.kev_from).toLocaleDateString()} because CISA couldn't be reached.`);
  if (feed.watch_from) stale.push(`The "Likely to be attacked" list is from ${new Date(feed.watch_from).toLocaleDateString()} because NVD couldn't be reached.`);
  $("#feed-warning").hidden = !stale.length;
  $("#feed-warning").textContent = stale.join(" ");
  renderFeed();
}
const matches = (v, q) => !q || [v.cve, v.vendor, v.product, v.summary].some(x => (x || "").toLowerCase().includes(q));
function renderFeed() {
  if (!feed) return;
  const q = $("#feed-filter").value.trim().toLowerCase();
  const kev = feed.kev || [], watch = feed.watch || [];
  $("#fs-kev").textContent = kev.length;
  $("#fs-year").textContent = kev.filter(v => daysAgo(v.added) <= 365).length;
  $("#fs-watch").textContent = watch.length;
  $("#fs-scanned").textContent = feed.watch_scanned ?? "–";
  const kevHits = kev.filter(v => matches(v, q));
  const kevRows = q || kevShowAll ? kevHits : kevHits.slice(0, KEV_SHOWN);
  setHTML("#kev-body", kevRows.length ? kevRows.map(v => `
    <tr>
      <td class="nowrap">${fmtDate(v.added)}${newBadge(v.added, 30)}</td>
      <td><strong>${esc(v.vendor)}</strong><br>${esc(v.product)}</td>
      <td class="desc">${esc(v.summary)}${v.ransomware ? '<br><span class="chip hot">Used by ransomware groups</span>' : ""}</td>
      <td class="nowrap">${pct(v.epss)}</td>
      <td class="nowrap">${nvdLink(v.cve)}</td>
    </tr>`).join("") : empty(5, q ? `No confirmed XSS attacks match "${esc(q)}".` : "CISA couldn't be reached, so this list is empty."));
  const more = $("#kev-more");
  more.hidden = !!q || kevHits.length <= KEV_SHOWN;
  more.textContent = kevShowAll ? "Show fewer" : `Show all ${kevHits.length}`;
  const watchRows = watch.filter(v => matches(v, q));
  setHTML("#watch-body", watchRows.length ? watchRows.map(v => `
    <tr>
      <td class="nowrap">${fmtDate(v.published)}${newBadge(v.published, 7)}</td>
      <td class="nowrap">${nvdLink(v.cve)}</td>
      <td>${v.vendor ? `<strong>${esc(v.vendor)}</strong><br>${esc(v.product)}` : '<span class="muted">Not listed yet</span>'}</td>
      <td>${v.reasons.map(r => `<span class="chip${/exploited|Top/.test(r) ? " hot" : ""}">${esc(r)}</span>`).join("")}</td>
      <td class="desc">${esc((v.summary || "").slice(0, 240))}${(v.summary || "").length > 240 ? "…" : ""}</td>
    </tr>`).join("") : empty(5, q ? `No new important XSS flaws match "${esc(q)}".`
      : feed.watch ? "No new XSS flaws in the last 30 days were serious enough to list." : "NVD couldn't be reached, so this list is empty."));
}
function renderTimeline() {
  $("#timeline").innerHTML = (window.XSS_INCIDENTS || []).map(c => `
    <li>
      <div class="year">${esc(c.year)}<small>${esc(c.when)}</small></div>
      <div class="case">
        <h3>${esc(c.title)}<span class="type-tag">${esc(c.type)} XSS</span></h3>
        <p class="who">${esc(c.who)}</p>
        <p>${esc(c.what)}</p>
        <p class="why"><b>Why it worked:</b> ${esc(c.why)}</p>
        <p class="src">Source: <a href="${esc(c.url)}" target="_blank" rel="noopener">${esc(c.source)}</a></p>
      </div>
    </li>`).join("");
}

/* ---------- actions (one listener for every button on every page) ---------- */
/* While an action runs its button is disabled and says so, so a slow request never looks like nothing happened. */
async function busy(btn, fn) {
  if (!btn) return fn();
  const label = btn.textContent;
  btn.disabled = true; btn.setAttribute("aria-busy", "true");
  const slow = setTimeout(() => { btn.textContent = "Working…"; }, 400);
  try { return await fn(); }
  finally { clearTimeout(slow); btn.textContent = label; btn.disabled = false; btn.removeAttribute("aria-busy"); }
}
const ACTIONS = {
  "example": b => { $("#url-input").value = b.dataset.url; runScan(b.dataset.url); },
  "run-mine": () => mySites.length ? runMonitor(mySites.map(s => s.url)) : toast("Add a website first", "err"),
  "run-all": () => runMonitor(null),
  "tranco": async () => { const r = await send("/api/monitor/tranco"); toast(r.ok ? "Tranco download started" : r.error, r.ok ? "ok" : "err"); loadMonitor(); },
  "feed-refresh": () => loadFeed(true),
  "kev-more": () => { kevShowAll = !kevShowAll; renderFeed(); },
  "mon-more": () => { monShowAll = !monShowAll; loadMonitor(); },
  "unmonitor": async b => { if (report(await send(`/api/sites/${b.dataset.id}`, null, "DELETE"), $("#mon-add-error"), "Website removed")) loadMonitor(); },
  "approve": async b => { if (report(await send(`/api/disclosures/${b.dataset.id}/approve`), $("#mon-add-error"), "Report approved: written to logs/outbox")) loadMonitor(); },
  "disclosure-status": async b => { if (report(await send(`/api/disclosures/${b.dataset.id}/status`, { status: b.dataset.status }), $("#mon-add-error"), `Marked ${b.dataset.status}`)) loadMonitor(); },
  "unfollow": async b => { if (report(await send(`/api/watch/sources/${b.dataset.id}`, null, "DELETE"), $("#src-error"), "Stopped following the log")) { loadSources(); loadWatch(); } },
  "resolve": async b => { if (report(await send(`/api/learning/conflicts/${encodeURIComponent(b.dataset.fp)}/resolve`, { label: +b.dataset.label }), $("#learn-error"), "Conflict resolved")) loadLearning(); },
};
document.addEventListener("click", async e => {
  const b = e.target.closest("[data-action]");
  if (!b || !ACTIONS[b.dataset.action] || b.disabled) return;
  e.preventDefault();
  await busy(b, () => ACTIONS[b.dataset.action](b));
});
document.addEventListener("change", async e => {
  const s = e.target.closest('[data-change="incident-status"]');
  if (!s) return;
  const res = await send(`/api/watch/incidents/${s.dataset.id}/status`, { status: s.value });
  toast(res.ok ? `Incident marked ${s.value}` : res.error, res.ok ? "ok" : "err");
  s.blur(); loadWatch();
});

/* ---------- forms ---------- */
const FORMS = {
  "scan-form": () => runScan($("#url-input").value.trim()),
  "mon-add-form": async () => {
    const url = $("#mon-add-url").value.trim();
    if (report(await send("/api/sites", { url }), $("#mon-add-error"))) { $("#mon-add-form").reset(); runMonitor([url]); }
  },
  "src-form": async () => {
    const site = $("#src-site").value.trim();
    if (report(await send("/api/watch/sources", { site, log_path: $("#src-path").value.trim() }), $("#src-error"), "Following the log")) {
      $("#src-form").reset(); await loadSources(); selectWatchSite(new URL(site).origin + "/");
    }
  },
  "upload-form": uploadLog,
  "learn-form": async () => {
    const validation = $("#learn-validation").checked;
    const res = await send("/api/learn", { text: $("#learn-text").value, label: +$("#learn-label").value, validation });
    if (report(res, $("#learn-error"), validation ? "Added to the validation set" : "Queued: the model is updating")) {
      $("#learn-form").reset(); loadLearning().then(schedule);
    }
  },
};
document.addEventListener("submit", async e => {
  const run = FORMS[e.target.id];
  if (!run) return;
  e.preventDefault();
  if (e.target.id === "scan-form") return run(e);             // the scan shows its own progress
  await busy(e.target.querySelector("button[type=submit]"), () => run(e));
});

document.addEventListener("DOMContentLoaded", () => {
  $("#watch-site").addEventListener("change", () => loadWatch());
  $("#feed-filter").addEventListener("input", renderFeed);
  renderTimeline();
  checkServer();
  setInterval(() => { if (!document.hidden) checkServer(); }, 30000);
  showPage(location.hash.slice(1) || "scanner");
});
