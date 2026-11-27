"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
let TARGETS = [];
let STATE = null; // last scan response
let selected = null;

async function api(path, body) {
  const res = await fetch(path, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {});
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).detail || msg; } catch (_) {}
    throw new Error(msg);
  }
  return res.json();
}

// ---------------------------------------------------------------- controls
async function loadTargets() {
  TARGETS = await api("/api/targets");
  $("#target").innerHTML = TARGETS.map((t, i) => `<option value="${i}">${esc(t.title)}</option>`).join("");
  fillVersions();
}

function fillVersions() {
  const t = TARGETS[+$("#target").value];
  const groups = {};
  for (const v of t.versions) (groups[v.group] ||= []).push(v);
  let html = `<option value="v0">v0 (the secure baseline itself)</option>`;
  for (const [g, vs] of Object.entries(groups)) {
    html += `<optgroup label="${esc(g)} (${vs.length})">` + vs.map((v) => `<option value="${esc(v.id)}">${esc(v.label)}${v.note && g === "Human-written changes" ? " · " + esc(v.note) : ""}</option>`).join("") + "</optgroup>";
  }
  $("#version").innerHTML = html;
  showPrompt();
}

function showPrompt() {
  const t = TARGETS[+$("#target").value];
  const v = t.versions.find((x) => x.id === $("#version").value);
  const p = $("#prompt");
  if (v && v.prompt) {
    p.innerHTML = `<b>What the agent was asked:</b> ${esc(v.prompt.trim())}`;
    p.hidden = false;
  } else if (v && v.group === "Seeded authorization bugs") {
    p.innerHTML = `<b>Seeded bug:</b> ${esc(v.note)}`;
    p.hidden = false;
  } else p.hidden = true;
}

async function runScan() {
  const t = TARGETS[+$("#target").value];
  const body = { target: t.file, version: $("#version").value, base_url: $("#baseurl").value.trim() || null };
  $("#run").disabled = true;
  $("#busy").hidden = false;
  $("#busy-text").textContent = body.base_url ? `Scanning ${body.base_url}…` : "Building the version and scanning…";
  try {
    STATE = await api("/api/scan", body);
    selected = null;
    render();
  } catch (e) {
    $("#empty").hidden = false;
    $("#result").hidden = true;
    $("#empty").innerHTML = `<h2>The scan did not run</h2><p>The version could not be started or scanned. The target's error output is below.</p><div class="error-box">${esc(e.message)}</div>`;
  } finally {
    $("#run").disabled = false;
    $("#busy").hidden = true;
  }
}

// ---------------------------------------------------------------- matrix
function render() {
  const { child, diff } = STATE;
  $("#empty").hidden = true;
  $("#result").hidden = false;
  const s = child.stats;
  const newF = diff.new_findings.length;
  const actors = child.identities;
  const verdict = STATE.version === "v0"
    ? (child.findings.length ? `<span class="bad">${child.findings.length} violations</span> in the baseline.` : `<span class="ok">No violations</span> in the baseline. This is the reference matrix every change is compared against.`)
    : newF
      ? `This change introduces <span class="bad">${newF} access-control violation${newF > 1 ? "s" : ""}</span>, ${diff.escalations.length} matrix cells moved from denied to confirmed access.`
      : `This change introduces <span class="ok">no access-control violations</span>.`;
  const added = diff.added_ops.length ? ` ${diff.added_ops.length} new operation${diff.added_ops.length > 1 ? "s" : ""} tested with no prior baseline.` : "";
  $("#verdict").innerHTML = verdict + `<span class="sub">${actors.length} identities, ${child.operations.length} operations, ${s.requests} requests in ${s.seconds} s.${added}${STATE.live ? " Scanned over live HTTP." : ""}</span>`;
  renderMatrix();
  renderFindings();
}

function cellClass(cell, ctx) {
  if (!cell) return "invalid";
  switch (cell.state) {
    case "ALLOW": return ctx.breach.has(cellKey(cell)) ? "breach" + (ctx.esc.has(cellKey(cell)) ? " esc" : "") : "allow";
    case "ALLOW?": return "unconf";
    case "DENY": return "deny";
    case "ERROR": return "error";
    default: return "invalid";
  }
}
const cellKey = (c) => `${c.op}|${c.actor}|${c.owner}`;

function breachSet(child) {
  const set = new Set();
  const byOpActor = {};
  for (const f of child.findings) (byOpActor[`${f.op}|${f.actor}`] ||= []).push(f);
  for (const c of child.cells) {
    if (c.state !== "ALLOW") continue;
    const fs = byOpActor[`${c.op}|${c.actor}`];
    if (!fs) continue;
    if (c.owner === "-" || fs.some((f) => f.victims.includes(c.owner) || f.rule === "R3")) set.add(cellKey(c));
  }
  return set;
}

function renderMatrix() {
  const { child, diff } = STATE;
  const actors = child.identities;
  const owners = actors.filter((i) => !i.anonymous);
  const idx = {};
  for (const c of child.cells) idx[cellKey(c)] = c;
  const ctx = { breach: breachSet(child), esc: new Set(diff.escalations.map((e) => `${e.op}|${e.actor}|${e.owner}`)) };
  const added = new Set(diff.added_ops);
  const groups = {};
  for (const op of child.operations) {
    const g = op.kind ? op.kind[0].toUpperCase() + op.kind.slice(1) : "Collections, account and admin";
    (groups[g] ||= []).push(op);
  }
  const ordered = Object.keys(groups).sort((a, b) => (a.startsWith("Collections") ? -1 : b.startsWith("Collections") ? 1 : a.localeCompare(b)));
  let h = "<thead><tr><th class='optitle' rowspan='2'>Operation</th>";
  for (const a of actors) h += `<th class="actor" colspan="${owners.length}">${esc(a.name)}<small>${a.anonymous ? "no token" : esc(a.role) + (a.privileged ? ", privileged" : "")}</small></th>`;
  h += "</tr><tr>";
  for (const a of actors) owners.forEach((o, i) => { h += `<th class="owner${i === 0 ? " first" : ""}" title="objects owned by ${esc(o.name)}">${o.name === a.name ? "own" : esc(o.name)}</th>`; });
  h += "</tr></thead><tbody>";
  for (const g of ordered) {
    h += `<tr class="group"><td colspan="${1 + actors.length * owners.length}">${esc(g)}</td></tr>`;
    for (const op of groups[g]) {
      h += `<tr class="${added.has(op.key) ? "newop" : ""}"><td class="op"><span class="m">${op.method}</span><code>${esc(op.path)}</code>${added.has(op.key) ? '<span class="tag">new in this change</span>' : ""}</td>`;
      for (const a of actors) {
        if (!op.kind) {
          const c = idx[`${op.key}|${a.name}|-`];
          h += `<td class="cell span first" colspan="${owners.length}">${btn(c, cellClass(c, ctx) + " wide")}</td>`;
        } else owners.forEach((o, i) => {
          const c = idx[`${op.key}|${a.name}|${o.name}`];
          h += `<td class="cell${i === 0 ? " first" : ""}">${btn(c, cellClass(c, ctx))}</td>`;
        });
      }
      h += "</tr>";
    }
  }
  $("#matrix").innerHTML = h + "</tbody>";
  $("#matrix").onclick = (e) => {
    const b = e.target.closest("button.cbtn");
    if (!b) return;
    showCell(idx[b.dataset.k]);
  };
}

function btn(c, cls) {
  if (!c) return `<i class="c invalid" title="not probed"></i>`;
  const title = `${c.actor} → ${c.owner === "-" ? "collection" : c.owner}: ${c.state}${c.status ? " (" + c.status + ")" : ""}${c.confirm ? ", " + c.confirm : ""}`;
  return `<button class="cbtn${selected === cellKey(c) ? " sel" : ""}" data-k="${esc(cellKey(c))}" title="${esc(title)}" aria-label="${esc(title)}"><i class="c ${cls}"></i></button>`;
}

// ---------------------------------------------------------------- findings
function renderFindings() {
  const { child } = STATE;
  const fs = child.findings;
  $("#findings-title").textContent = fs.length ? `Findings (${fs.length})` : "Findings";
  if (!fs.length) {
    $("#findings").innerHTML = `<li class="none">No confirmed violations. Unconfirmed 2xx responses are shown in the matrix but are never reported.</li>`;
    $("#detail").hidden = true;
    return;
  }
  $("#findings").innerHTML = fs.map((f, i) => `<li><button data-i="${i}">
      <span class="sev ${f.severity}"></span>
      <span><span class="t">${esc(f.title)}</span>
      <span class="meta">${f.severity} · ${f.cwe} · rule ${f.rule}${f.delta === "new" && STATE.version !== "v0" ? ' · <span class="new">new in this change</span>' : ""}</span></span>
    </button></li>`).join("");
  $("#findings").onclick = (e) => {
    const b = e.target.closest("button[data-i]");
    if (!b) return;
    document.querySelectorAll("#findings button").forEach((x) => x.classList.toggle("sel", x === b));
    showFinding(fs[+b.dataset.i]);
  };
  showFinding(fs[0]);
  document.querySelector("#findings button").classList.add("sel");
}

function exchange(id) {
  const e = STATE.child.trace[id];
  if (!e) return "";
  const cls = e.status >= 500 ? "s5" : e.status >= 300 ? "s4" : "s2";
  let req = "";
  if (e.json !== undefined) req = JSON.stringify(e.json);
  else if (e.files) req = "multipart: " + Object.entries(e.files).map(([k, v]) => `${k}=${v}`).join(", ");
  if (e.params && Object.keys(e.params).length) req = "?" + new URLSearchParams(e.params).toString() + (req ? "  " + req : "");
  return `<div class="ex"><div class="h">${esc(e.method)} ${esc(e.url)} → <span class="${cls}">${e.status ?? "error"}</span> <span class="who">as ${esc(e.actor)}, ${esc(e.phase)}</span></div>
    ${req ? `<pre>${esc(req)}</pre>` : ""}<pre>${esc(pretty(e.response))}</pre></div>`;
}
function pretty(t) { try { return JSON.stringify(JSON.parse(t), null, 1); } catch (_) { return t; } }

function showFinding(f) {
  const ev = f.evidence[0];
  const d = $("#detail");
  d.hidden = false;
  d.innerHTML = `<h3>${esc(f.title)}</h3><p>${esc(f.detail)}</p>
    <p>Victims: ${f.victims.map(esc).join(", ") || "none"}. Evidence on ${f.evidence.length} object${f.evidence.length > 1 ? "s" : ""}.</p>
    <div class="lbl">Proof of concept <button class="copy" id="copy">Copy</button></div><pre id="poc">${esc(f.poc)}</pre>
    <div class="lbl">Requests that confirm it</div>${ev.trace.map(exchange).join("")}`;
  $("#copy").onclick = () => navigator.clipboard.writeText(f.poc).then(() => { $("#copy").textContent = "Copied"; });
  highlight(`${f.op}|${f.actor}|${ev.owner}`);
}

function showCell(c) {
  if (!c) return;
  const d = $("#detail");
  d.hidden = false;
  d.innerHTML = `<h3>${esc(c.op)}</h3><p>As <b>${esc(c.actor)}</b> on ${c.owner === "-" ? "the collection" : "an object owned by <b>" + esc(c.owner) + "</b>"}: <b>${esc(c.state)}</b>${c.status ? " (HTTP " + c.status + ")" : ""}. ${esc(c.confirm || "")}</p>
    ${c.exposes && c.exposes.length ? `<p>Response contained objects owned by ${c.exposes.map(esc).join(", ")}.</p>` : ""}
    ${c.trace.map(exchange).join("") || "<p>No request was sent for this cell.</p>"}`;
  highlight(cellKey(c));
}

function highlight(k) {
  selected = k;
  document.querySelectorAll("#matrix button.cbtn").forEach((b) => b.classList.toggle("sel", b.dataset.k === k));
}

// ---------------------------------------------------------------- study tab
async function loadStudy() {
  const el = $("#study");
  try {
    const r = await api("/api/study");
    el.innerHTML = r.html;
  } catch (e) {
    el.innerHTML = `<h2>No study results yet</h2><p>Run <code>python -m authz.study</code> and then <code>python -m authz.analyze</code>.</p>`;
  }
}

document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll(".tabs button").forEach((x) => x.setAttribute("aria-selected", x === b));
  $("#tab-scan").hidden = b.dataset.tab !== "scan";
  $("#tab-study").hidden = b.dataset.tab !== "study";
  if (b.dataset.tab === "study") loadStudy();
}));
$("#target").addEventListener("change", fillVersions);
$("#version").addEventListener("change", showPrompt);
$("#run").addEventListener("click", runScan);
loadTargets().catch((e) => { $("#empty").innerHTML = `<h2>Console could not load targets</h2><div class="error-box">${esc(e.message)}</div>`; });
