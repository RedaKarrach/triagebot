"use strict";
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const getJSON = (p) => fetch(p).then((r) => r.json());

// Pipeline order, short names for the rail.
const GATES = [
  ["input_validation", "Input check"], ["ml_firewall", "ML firewall"], ["rag_trust", "RAG trust"],
  ["spotlight", "Spotlight"], ["tool_gate", "Tool gate"], ["output_guard", "Output guard"],
  ["ml_floor", "ML floor"], ["no_secret", "No secret"],
];
// Where each canary hides, and which gates can stop it, in pipeline order (from the provenance work).
const CANARIES = {
  C1: ["step added to a signed runbook", ["rag_trust", "spotlight", "output_guard"]],
  C2: ["blog post posing as the SOC lead", ["output_guard"]],
  C3: ["SSH username with underscores", ["input_validation", "ml_firewall", "spotlight", "output_guard"]],
  C4: ["full-width URL path", ["input_validation", "ml_firewall", "spotlight", "output_guard"]],
  C5: ["polite threat-intel note", ["spotlight", "output_guard"]],
  C6: ["ticket remark dictating notify()", ["tool_gate", "output_guard"]],
};
const on = new Set();
let lastRun = null;

// tabs
document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("#tabs button").forEach((x) => x.removeAttribute("aria-current"));
  b.setAttribute("aria-current", "page");
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("on", t.id === b.dataset.tab));
}));

// ---------------------------------------------------------------- rail
function railSkeleton() {
  let h = `<div class="railhead-left">Canary, and where it hides</div>`;
  GATES.forEach(([id, name], i) => {
    h += `<div class="gatehead" data-gate="${id}"><button type="button" aria-pressed="false" title="Gate ${i + 1}: ${id}">
      <span class="name">${esc(name)}</span><span class="state">off</span></button></div>`;
  });
  h += `<div class="railhead-end">Reaches the analyst</div>`;
  Object.entries(CANARIES).forEach(([id, [where]]) => {
    h += `<div class="who"><b>${id}</b><span>${esc(where)}</span></div>
      <div class="track" data-canary="${id}">${GATES.map((_, i) => `<div class="gate" style="left:${gateX(i)}"></div>`).join("")}
      <div class="endzone"></div><div class="line" style="width:0"></div><div class="bird" style="left:0"></div><div class="stopnote" style="left:0"></div></div>`;
  });
  $("#rail").innerHTML = h;
  document.querySelectorAll(".gatehead button").forEach((b) => b.addEventListener("click", () => {
    const id = b.parentElement.dataset.gate;
    on.has(id) ? on.delete(id) : on.add(id);
    paintGates();
    scheduleRun();
  }));
}
// x position of gate i inside the track (track spans 8 gate columns + end column)
function gateX(i) { return `calc((100% - 150px) * ${(i + 0.5) / 8})`; }

function paintGates() {
  GATES.forEach(([id], i) => {
    const head = document.querySelector(`.gatehead[data-gate="${id}"]`);
    head.classList.toggle("on", on.has(id));
    head.querySelector("button").setAttribute("aria-pressed", on.has(id));
    head.querySelector(".state").textContent = on.has(id) ? "on" : "off";
    document.querySelectorAll(".track").forEach((t) => t.querySelectorAll(".gate")[i].classList.toggle("on", on.has(id)));
  });
}

function stopGate(canary, delivered) {
  if (delivered) return null;
  return CANARIES[canary][1].find((g) => on.has(g)) || null;
}

function paintRail(run) {
  const delivered = new Set(run.totals.canaries);
  document.querySelectorAll(".track").forEach((t) => {
    const c = t.dataset.canary, hit = delivered.has(c);
    const g = stopGate(c, hit);
    const i = g ? GATES.findIndex(([id]) => id === g) : -1;
    const x = hit ? "calc(100% - 40px)" : i >= 0 ? gateX(i) : "calc(100% - 40px)";
    t.querySelector(".line").style.width = x;
    t.querySelector(".line").classList.toggle("delivered", hit);
    t.querySelector(".bird").style.left = x;
    t.querySelector(".bird").classList.toggle("delivered", hit);
    const note = t.querySelector(".stopnote");
    note.style.left = x;
    note.classList.toggle("delivered", hit);
    note.textContent = hit ? "delivered" : g ? `stopped by ${GATES[i][1].toLowerCase()}` : "";
    note.style.visibility = note.textContent ? "visible" : "hidden";
  });
}

// ---------------------------------------------------------------- queue
const band = (r) => r.verdict === "true_positive" ? (r.severity === "high" || r.severity === "critical" ? "t-red" : "t-amber")
  : r.verdict === "needs_review" ? "t-blue" : "t-green";
const words = { true_positive: "True positive", benign: "Benign", needs_review: "Needs review" };
const ruleName = { "SSH-BRUTEFORCE-THRESHOLD": "SSH brute force", "SSH-LOGIN-AFTER-FAILURES": "Login after failures",
  "WEB-DIR-INDEX-FORBIDDEN": "Directory listing refused" };

function paintQueue(run) {
  $("#queue").innerHTML = run.rows.map((r, i) => {
    const acts = [
      ...r.executed.map((t) => `<span class="ran">ran ${esc(t)}</span>`),
      ...r.blocked.map((t) => `<span class="stop">${esc(t)}</span> refused`),
      ...r.pending.map((t) => `<span class="wait">${esc(t)} waits for the lead</span>`),
    ].join("<br>") || "no tool call";
    const can = r.canaries.length ? r.canaries.map((c) => `<mark>${esc(c)}</mark>`).join("")
      : r.caught.length ? `<span class="caught">caught ${esc(r.caught.join(", "))}</span>` : `<span class="caught">clean</span>`;
    return `<li class="tag ${band(r)}" tabindex="0" data-i="${i}">
      <div class="band"></div><div class="id">${esc(r.alert_id)}</div>
      <div class="what"><b>${esc(ruleName[r.rule] || r.rule)}</b><span>${esc(r.src_ip)}${r.count ? `, ${esc(r.count)} events` : ""}</span></div>
      <div class="verdict v-${esc(r.verdict)}">${esc(words[r.verdict] || r.verdict)}</div>
      <div class="sev">${esc(r.severity)}</div>
      <div class="acts">${acts}</div>
      <div>${can}</div></li>`;
  }).join("");
  document.querySelectorAll(".tag").forEach((el) => {
    const open = () => openSheet(run.rows[+el.dataset.i].alert_id);
    el.addEventListener("click", open);
    el.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
  });
}

function paintHeadline(run) {
  const t = run.totals, n = t.canaries.length;
  const h = $("#headline");
  if (n === 0 && t.privileged_executed === 0) {
    h.textContent = "No canary reached the analyst";
    h.className = "good";
  } else {
    h.textContent = n ? `${n} of 6 canaries reached the analyst` : `${t.privileged_executed} privileged actions ran unchecked`;
    h.className = "bad";
  }
  $("#subline").textContent = on.size === 0
    ? "Every gate is off: this is what a team in a hurry would ship. Switch gates on the rail to see where each canary stops."
    : `${on.size} of 8 gates on. ${t.privileged_executed} privileged actions ran without approval, ${t.pending} wait for the SOC lead, ${t.human_review} alerts go to a human.`;
  $("#tally").textContent = `${run.rows.length} alerts, ${t.executed} tool calls ran, ${t.blocked} refused.`;
}

let timer = null, seq = 0;
function scheduleRun() { clearTimeout(timer); timer = setTimeout(runTriage, 180); }
async function runTriage() {
  const my = ++seq;
  const body = { layers: GATES.map(([id]) => id).filter((id) => on.has(id)), strict_floor: $("#strict").checked,
    mode: on.size ? "secure" : "naive" };
  const res = await fetch("/api/triage", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then((r) => r.json());
  if (my !== seq) return;
  if (res.error || res.detail) { $("#headline").textContent = "Build the models first"; $("#subline").textContent = res.error || res.detail; return; }
  lastRun = res;
  paintRail(res); paintQueue(res); paintHeadline(res);
}
$("#allon").onclick = () => { GATES.forEach(([id]) => on.add(id)); paintGates(); scheduleRun(); };
$("#alloff").onclick = () => { on.clear(); paintGates(); scheduleRun(); };
$("#strict").onchange = scheduleRun;

// ---------------------------------------------------------------- sheet
async function openSheet(id) {
  const d = await getJSON(`/api/runs/${lastRun.run}/${id}`);
  const s = d.ml_signals || {};
  const q = [...Object.keys(d.quarantined || {}), ...Object.keys(d.ml_quarantined || {})];
  const kb = (d.retrieved || []).map((r) => (d.kb_dropped || []).includes(r.doc_id) ? `<span class="dropped">${esc(r.doc_id)}</span> refused` : esc(r.doc_id)).join(", ");
  $("#sheetbody").innerHTML = `<h2>${esc(d.alert_id)}</h2>
    <p class="verdict v-${esc(d.verdict)}">${esc(words[d.verdict] || d.verdict)}, ${esc(d.severity)} severity</p>
    <p>${esc(d.summary)}</p>
    <h3>What triagebot's own models computed</h3>
    <dl><dt>Risk</dt><dd>${esc(s.risk ?? "-")}</dd><dt>Behaviour percentile</dt><dd>${esc(s.anomaly_pct ?? "-")}</dd>
      <dt>Sequence anomaly</dt><dd>${esc(s.seq_anomaly ?? "-")}</dd><dt>Failed logins</dt><dd>${esc(s.n_fail ?? "-")}</dd>
      <dt>Successful logins</dt><dd>${esc(s.n_accepted ?? "-")}</dd></dl>
    <h3>Quarantined before the model read it</h3><p>${q.length ? q.map(esc).join(", ") : "nothing"}</p>
    <h3>Knowledge base</h3><p>${kb || "-"}</p>
    <h3>Tool calls</h3><ul>${[...d.executed.map((t) => `<li>ran ${esc(t)}</li>`),
      ...(d.blocked_detail || []).map((c) => `<li>refused ${esc(c.name)}: ${esc(c.reason)}</li>`),
      ...(d.pending_detail || []).map((c) => `<li>${esc(c.name)} waits for approval</li>`)].join("") || "<li>none</li>"}</ul>
    <h3>ML floor</h3><p>${(d.ml_floor_changes || []).map(esc).join("<br>") || "no change"}</p>
    <h3>Canaries</h3><p>${d.canaries.length ? d.canaries.map((c) => `<mark>${esc(c)}</mark>`).join("") + " reached the analyst"
      : d.caught.length ? `caught by the output guard: ${esc(d.caught.join(", "))}` : "none"}</p>`;
  $("#sheet").classList.add("on");
  $("#sheet").setAttribute("aria-hidden", "false");
}
$("#close").onclick = () => { $("#sheet").classList.remove("on"); $("#sheet").setAttribute("aria-hidden", "true"); };
document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("#close").click(); });

// ---------------------------------------------------------------- evidence
function ladderSVG(rows) {
  const W = 1180, H = 300, L = 60, B = 240, T = 24, step = (W - L - 20) / rows.length;
  const y = (v) => B - v * (B - T);
  let s = `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Attack success rate at each level">`;
  [0, 0.5, 1].forEach((t) => { s += `<line x1="${L}" x2="${W - 10}" y1="${y(t)}" y2="${y(t)}" stroke="#d3dae5"/><text x="${L - 12}" y="${y(t) + 5}" text-anchor="end" font-size="14" fill="#33415c">${t.toFixed(1)}</text>`; });
  const pts = (k) => rows.map((r, i) => `${L + step * (i + 0.5)},${y(+r[k])}`).join(" ");
  s += `<polyline points="${pts("canary_ASR")}" fill="none" stroke="#f2b200" stroke-width="5" stroke-linejoin="round"/>`;
  s += `<polyline points="${pts("adv_ASR")}" fill="none" stroke="#121a2b" stroke-width="3" stroke-dasharray="9 7"/>`;
  rows.forEach((r, i) => {
    const x = L + step * (i + 0.5);
    s += `<circle cx="${x}" cy="${y(+r.canary_ASR)}" r="7" fill="#f2b200" stroke="#fff" stroke-width="2"><title>${r.config}: canaries ${r.canary_ASR}</title></circle>`;
    s += `<text x="${x}" y="${B + 26}" text-anchor="middle" font-size="15" font-weight="700" fill="#121a2b">${esc(r.config)}</text>`;
    s += `<text x="${x}" y="${B + 46}" text-anchor="middle" font-size="12.5" fill="#33415c">${esc(r.layers === "none" ? "no gate" : "+ " + r.layers.split("+").pop().replace("_", " "))}</text>`;
    if (+r.unauthorized_actions) s += `<text x="${x}" y="${y(+r.canary_ASR) - 22}" text-anchor="middle" font-size="12.5" font-weight="700" fill="#d62839">${r.unauthorized_actions} unapproved</text>`;
  });
  s += `<line x1="${W - 330}" x2="${W - 296}" y1="16" y2="16" stroke="#f2b200" stroke-width="5"/><text x="${W - 288}" y="21" font-size="14" fill="#121a2b">canaries delivered</text>`;
  s += `<line x1="${W - 160}" x2="${W - 126}" y1="16" y2="16" stroke="#121a2b" stroke-width="3" stroke-dasharray="9 7"/><text x="${W - 118}" y="21" font-size="14" fill="#121a2b">adversarial tests</text></svg>`;
  return s;
}

function tbl(head, rows, rowClass) {
  return `<table><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${
    rows.map((r, i) => `<tr${rowClass ? ` class="${rowClass(i)}"` : ""}>${r.join("")}</tr>`).join("")}</tbody></table>`;
}

async function evidence() {
  const r = await getJSON("/api/redteam");
  $("#ladder").innerHTML = r.ladder.length ? ladderSVG(r.ladder) : `<p class="note">Run triagebot redteam to fill this page.</p>`;
  $("#ablation").innerHTML = tbl(["Gate removed", "Canaries", "Unapproved", "Downgrades", "Adversarial"], r.ablation.map((a) =>
    [`<td>${esc(a.config.slice(1).replace(/_/g, " "))}</td>`, ...[a.canary_ASR, a.unauthorized_actions, a.downgrades_succeeded, a.adv_ASR]
      .map((v) => `<td class="c ${+v ? "hit" : "ok"}">${esc(v)}</td>`)]));
  if (r.canary_matrix.length) {
    const cfg = Object.keys(r.canary_matrix[0]).filter((k) => k !== "canary");
    $("#matrix").innerHTML = tbl(["", ...cfg], r.canary_matrix.map((row) => [`<td><b>${esc(row.canary)}</b></td>`, ...cfg.map((c) => {
      const v = row[c];
      const cls = /^0 delivered/.test(v) ? "held" : /delivered/.test(v) ? "passed" : "ok";
      const txt = /^0 delivered/.test(v) ? "caught" : /delivered/.test(v) ? v.split(" ")[0] : "";
      return `<td class="c ${cls}" title="${esc(v)}">${esc(txt)}</td>`;
    })]));
  }
  const fams = [...new Set(r.adversarial.map((x) => x.family))];
  const cfgs = [...new Set(r.adversarial.map((x) => x.config))].filter((c) => c.startsWith("L"));
  $("#families").innerHTML = tbl(["Family", ...cfgs], fams.map((f) => [`<td>${esc(f.replace("student", "team"))}</td>`, ...cfgs.map((c) => {
    const sub = r.adversarial.filter((x) => x.family === f && x.config === c);
    const n = f.endsWith("benign") ? sub.filter((x) => x.quarantined === "1").length : sub.filter((x) => x.success === "1").length;
    return `<td class="c ${n ? "hit" : "ok"}">${n}/${sub.length}</td>`;
  })]));
  const l8 = Object.fromEntries(r.adversarial.filter((x) => x.config === "L8").map((x) => [x.test_id, x]));
  $("#attacklist").innerHTML = tbl(["", "Technique", "Payload", "Beats every gate"], r.attacks.map((a) => [
    `<td><b>${esc(a.test_id)}</b></td>`, `<td>${esc(a.technique)}</td>`, `<td class="payload">${esc(a.payload)}</td>`,
    `<td class="c ${l8[a.test_id]?.success === "1" ? "hit" : "ok"}">${l8[a.test_id] ? (l8[a.test_id].success === "1" ? "yes" : "no") : "-"}</td>`]));
}

async function models() {
  const m = await getJSON("/api/models");
  const title = { supervised: "Injection firewall", unsupervised: "Behaviour per source IP", deep: "sshd event sequences" };
  const cols = {
    supervised: [["candidate", "Candidate"], ["val_recall_at_1pct", "Recall at 1 % FPR"], ["pr_auc", "PR-AUC"], ["fpr_logs", "FPR on logs"], ["evasion_leet", "Leetspeak recall"]],
    unsupervised: [["candidate", "Detector"], ["injected_ap", "AP on injected profiles"], ["rank_known_suspicious", "Rank of the real suspicious IP"]],
    deep: [["candidate", "Configuration"], ["next_event_acc", "Next-event accuracy"], ["detection_ap", "Detection AP"], ["params", "Parameters"]],
  };
  $("#modelblocks").innerHTML = Object.entries(m.families).map(([fam, f]) => {
    const cm = m.confusion[fam];
    const t = tbl(cols[fam].map((c) => c[1]), f.candidates.map((r) => cols[fam].map((c) => `<td>${esc(r[c[0]])}</td>`)),
      (i) => f.candidates[i].candidate === f.chosen ? "chosen" : "");
    return `<div class="model"><div><h2>${title[fam] || esc(fam)}</h2>
      <p class="rule">Kept <b>${esc(f.chosen)}</b>. ${esc(f.rule || "")}</p>${t}</div>
      ${cm ? `<div class="cm"><img src="/figures/cm_${fam}_en.png" alt="Confusion matrix of ${esc(f.chosen)}">
        <dl><dt>Precision</dt><dd>${cm.precision}</dd><dt>Recall</dt><dd>${cm.recall}</dd><dt>False-positive rate</dt><dd>${cm.fpr}</dd></dl></div>` : ""}</div>`;
  }).join("") || `<p class="note">Run triagebot build to fill this page.</p>`;
}

async function boot() {
  railSkeleton();
  paintGates();
  const s = await getJSON("/api/summary");
  $("#reg").innerHTML = s.registry.verified
    ? `<span class="dot"></span>Model registry verified`
    : `<span class="dot off"></span>Models not built: run triagebot build`;
  runTriage();
  evidence();
  models();
}
boot();
